"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.scanArchiveStream = scanArchiveStream;
const frameCodec_1 = require("./frameCodec");
const quarantine_1 = require("../auth/quarantine");
const checksum_1 = require("../protocol/checksum");
const constants_1 = require("../protocol/constants");
const frameCodec_2 = require("./frameCodec");
/** 非篡改类失败码：保持兼容的签名策略拒绝。 */
const NON_TAMPER_AUTH_CODES = new Set([
    'AUTH_STRICT_REQUIRED',
    'AUTH_POLICY_REJECTED',
]);
/** 未知槽/跨台槽无法定位受影响代次，采取服务台级封锁。 */
const BOOTH_WIDE_AUTH_CODES = new Set([
    'AUTH_UNKNOWN_KEY_SLOT',
    'AUTH_KEY_BOOTH_SCOPE_MISMATCH',
    'AUTH_TRAILER_MISSING',
    'AUTH_TRAILER_MALFORMED',
]);
function buildCorruptDiagnostic(source, startOffset, endOffset, code, message, resynced, recoveredAtOffset) {
    const safeEnd = Math.max(startOffset, Math.min(source.byteLength, endOffset));
    return {
        startOffset,
        endOffset: safeEnd,
        skippedBytes: safeEnd - startOffset,
        primaryErrorCode: code,
        message,
        resynced,
        recoveredAtOffset,
        rawSpanSha256: (0, checksum_1.sha256Hex)(source, startOffset, safeEnd),
        hexPreview: (0, checksum_1.hexSlicePreview)(source, startOffset, safeEnd, 24),
    };
}
function hasStbfMagicAt(source, pos) {
    return (pos + 4 <= source.byteLength &&
        source[pos] === 0x53 &&
        source[pos + 1] === 0x54 &&
        source[pos + 2] === 0x42 &&
        source[pos + 3] === 0x46);
}
function isNextBoundaryAligned(source, afterOffset, budget) {
    if (afterOffset === source.byteLength)
        return true;
    if (source.byteLength - afterOffset < constants_1.STBF_HEADER_BYTES || !hasStbfMagicAt(source, afterOffset)) {
        return false;
    }
    try {
        const nextHeader = (0, frameCodec_2.decodeFrameHeaderAt)(source, afterOffset, budget);
        return afterOffset + constants_1.STBF_HEADER_BYTES + nextHeader.compressedLength <= source.byteLength;
    }
    catch {
        return false;
    }
}
function searchForwardResync(source, searchStart, nextFrameIndex, budget, strictDualFrameLookahead, authContext) {
    const maxCandidateStart = Math.min(source.byteLength - constants_1.STBF_HEADER_BYTES, searchStart + budget.maxRecoveryScanBytes);
    let decoysRejected = 0;
    let fallbackIsolatedCandidate = null;
    for (let pos = searchStart; pos <= maxCandidateStart; pos += 1) {
        if (!hasStbfMagicAt(source, pos))
            continue;
        try {
            (0, frameCodec_2.decodeFrameHeaderAt)(source, pos, budget);
        }
        catch {
            decoysRejected += 1;
            continue;
        }
        let candidateEnvelope;
        try {
            if (authContext) {
                const inspected = (0, frameCodec_1.inspectRecordFrameDetailed)(source, pos, nextFrameIndex, budget, authContext);
                if (!inspected.envelope) {
                    decoysRejected += 1;
                    continue;
                }
                candidateEnvelope = inspected.envelope;
            }
            else {
                candidateEnvelope = (0, frameCodec_2.decodeRecordFrameAt)(source, pos, nextFrameIndex, budget);
            }
        }
        catch {
            decoysRejected += 1;
            continue;
        }
        if (isNextBoundaryAligned(source, candidateEnvelope.endOffset, budget)) {
            return { recoveredEnvelope: candidateEnvelope, decoysRejected };
        }
        if (!strictDualFrameLookahead && fallbackIsolatedCandidate === null) {
            fallbackIsolatedCandidate = candidateEnvelope;
        }
        else {
            decoysRejected += 1;
        }
    }
    return { recoveredEnvelope: fallbackIsolatedCandidate, decoysRejected };
}
function toCodecFailure(err, fallbackOffset) {
    if (err instanceof constants_1.WireCodecError) {
        return { code: err.code, message: err.message };
    }
    return { code: 'PAYLOAD_MALFORMED_FIELD', message: `[unexpected@${fallbackOffset}] ${err instanceof Error ? err.message : String(err)}` };
}
function sequenceKey(boothId, slotId, generation, batchId) {
    return `${boothId}|${slotId ?? '-'}|${generation ?? '-'}|${batchId ?? '-'}`;
}
function scanArchiveStream(source, options) {
    const budget = (0, constants_1.resolveDecodeBudget)(options?.budget);
    const resyncOnCorruption = options?.resyncOnCorruption ?? true;
    const strictDualFrameLookahead = options?.strictDualFrameLookahead ?? false;
    const archiveSha256 = (0, checksum_1.sha256Hex)(source);
    const authPolicy = options?.auth;
    const authContext = authPolicy
        ? { keyRing: authPolicy.keyRing, requireAuthentication: authPolicy.requireAuthentication }
        : undefined;
    const quarantine = authPolicy?.quarantine ?? (authPolicy ? new quarantine_1.TamperQuarantine() : undefined);
    const tamperPolicy = authPolicy?.tamperPolicy ?? 'quarantine';
    const sequences = new Map();
    if (source.byteLength > budget.maxArchiveBytes) {
        const span = buildCorruptDiagnostic(source, 0, source.byteLength, 'ARCHIVE_SIZE_EXCEEDED', `输入字节流长度 ${source.byteLength} 超出归档预算上限 ${budget.maxArchiveBytes}`, false, null);
        return {
            archiveSha256, totalBytes: source.byteLength, containerHeader: null, frames: [],
            corruptSpans: [span], decoyCandidatesRejected: 0, resyncCount: 0,
            unrecoveredBytes: source.byteLength, isClean: false,
            tamperEvents: [], quarantinedFrames: [], policyRejections: [],
        };
    }
    const frames = [];
    const corruptSpans = [];
    const policyRejections = [];
    let decoyCandidatesRejected = 0;
    let resyncCount = 0;
    let unrecoveredBytes = 0;
    let containerHeader = null;
    let cursor = 0;
    let lastPhysicalFaultEnd = null;
    // 认证帧的 HMAC 计算同样受独立预算约束：即便大量帧被拒签，也不会无限累积哈希算力开销。
    let hmacFramesProcessed = 0;
    const markPhysicalFault = (startOffset, endOffset, code, message, resynced, recoveredAt) => {
        corruptSpans.push(buildCorruptDiagnostic(source, startOffset, endOffset, code, message, resynced, recoveredAt));
        lastPhysicalFaultEnd = endOffset;
        for (const tracker of sequences.values())
            tracker.resyncBaselinePending = true;
    };
    const registerTamper = (args) => {
        const boothId = args.reference?.boothId ?? args.record?.boothId ?? 'UNKNOWN';
        const authSeq = args.reference?.authSeq ?? args.authSeq;
        const boothWide = BOOTH_WIDE_AUTH_CODES.has(args.code) || args.reference === null;
        const scope = boothWide ? 'BOOTH' : 'KEY_GENERATION';
        return quarantine.registerTamper({
            boothId,
            keySlotId: args.reference?.keySlotId ?? null,
            keyGeneration: args.reference?.keyGeneration ?? null,
            authBatchId: args.reference?.authBatchId ?? null,
            authSeq,
            scope,
            blockedFromAuthSeq: boothWide ? null : authSeq,
            code: args.code,
            message: args.message,
            frameStartOffset: args.startOffset,
            frameEndOffset: args.endOffset,
            sequenceContext: args.authSeq === null ? '' : `authSeq=${args.authSeq}`,
            source,
        });
    };
    /**
     * 认证感知的逐帧处理。返回该帧消费到的结束偏移与接受状态。
     * 物理结构性错误直接抛出，由外层统一重同步。
     */
    const processFrameAt = (offset, frameIndex) => {
        if (!authContext) {
            const envelope = (0, frameCodec_2.decodeRecordFrameAt)(source, offset, frameIndex, budget);
            return { endOffset: envelope.endOffset, acceptedEnvelope: envelope, physicalFault: false };
        }
        const inspected = (0, frameCodec_1.inspectRecordFrameDetailed)(source, offset, frameIndex, budget, authContext);
        const reference = inspected.authReference;
        const record = inspected.partialRecord;
        const frameEnd = inspected.frameEnd ?? offset + constants_1.STBF_HEADER_BYTES;
        const verdict = inspected.verdict;
        if (inspected.envelope) {
            // 验签通过：再做故障域封锁与序号连续性判定。
            const boothId = inspected.envelope.record.boothId;
            const authRef = inspected.envelope.authReference;
            const slotId = authRef?.keySlotId ?? null;
            const generation = authRef?.keyGeneration ?? null;
            const batchId = authRef?.authBatchId ?? null;
            const authSeq = authRef?.authSeq ?? null;
            let blockedBy = null;
            if (quarantine && tamperPolicy === 'quarantine') {
                const gate = quarantine.check({ boothId, keySlotId: slotId, keyGeneration: generation, authSeq });
                const historicalExempt = quarantine.allowsHistoricalRetiredFrame({
                    boothId, keySlotId: slotId, keyGeneration: generation, authSeq,
                    trustLevel: inspected.envelope.trustLevel,
                });
                if (gate.blocked && !historicalExempt)
                    blockedBy = gate.eventId;
            }
            if (blockedBy !== null) {
                quarantine.recordQuarantinedFrame(blockedBy, source, { start: offset, end: frameEnd }, authRef, 'AUTH_QUARANTINE_ACTIVE');
                return { endOffset: frameEnd, acceptedEnvelope: null, physicalFault: false };
            }
            if (authRef) {
                const key = sequenceKey(boothId, slotId, generation, batchId);
                const tracker = sequences.get(key);
                // 仅当本帧未落在任何已封锁作用域内时，才允许建立/推进序号基线；
                // 这样历史批次也不能被伪造成“更早、更小序号”从而突破已封锁代次的判定。
                const inBlockedScope = quarantine
                    ? quarantine.check({ boothId, keySlotId: slotId, keyGeneration: generation, authSeq }).blocked
                    : false;
                if (!tracker) {
                    sequences.set(key, { batchId, lastSeq: authSeq, resyncBaselinePending: false });
                }
                else if (tracker.batchId !== batchId) {
                    sequences.set(key, { batchId, lastSeq: authSeq, resyncBaselinePending: false });
                }
                else if (authSeq === tracker.lastSeq + 1) {
                    tracker.lastSeq = authSeq;
                    tracker.resyncBaselinePending = false;
                }
                else if (tracker.resyncBaselinePending && !inBlockedScope) {
                    // 刚刚跳过物理损坏区：允许一次基线重设，不上升为篡改。
                    tracker.lastSeq = authSeq;
                    tracker.resyncBaselinePending = false;
                }
                else {
                    const reason = authSeq <= tracker.lastSeq
                        ? `同台认证序号回退/重放: seq=${authSeq} <= last=${tracker.lastSeq}`
                        : `同台认证序号断裂: 期望 ${tracker.lastSeq + 1} 实际 ${authSeq}（中间帧被抽除）`;
                    const event = registerTamper({
                        boothId, reference: authRef, record, code: authSeq <= tracker.lastSeq ? 'AUTH_SEQ_REPLAYED' : 'AUTH_SEQ_OUT_OF_ORDER',
                        message: reason, startOffset: offset, endOffset: frameEnd, authSeq,
                    });
                    if (tamperPolicy === 'quarantine') {
                        quarantine.recordQuarantinedFrame(event.eventId, source, { start: offset, end: frameEnd }, authRef, 'AUTH_SEQ_OUT_OF_ORDER');
                        return { endOffset: frameEnd, acceptedEnvelope: null, physicalFault: false };
                    }
                }
            }
            return { endOffset: frameEnd, acceptedEnvelope: inspected.envelope, physicalFault: false };
        }
        // 验签失败：外层帧结构与双层 CRC 均已通过，属于认证层面异常。
        const code = verdict.failureCode ?? 'AUTH_SIGNATURE_INVALID';
        if (NON_TAMPER_AUTH_CODES.has(code)) {
            policyRejections.push({
                startOffset: offset,
                endOffset: frameEnd,
                boothId: reference?.boothId ?? record?.boothId ?? null,
                code,
                message: verdict.failureMessage ?? '认证策略拒绝',
            });
            return { endOffset: frameEnd, acceptedEnvelope: null, physicalFault: false };
        }
        if (tamperPolicy === 'isolate-frame') {
            policyRejections.push({
                startOffset: offset,
                endOffset: frameEnd,
                boothId: reference?.boothId ?? record?.boothId ?? null,
                code,
                message: verdict.failureMessage ?? '认证失败（逐帧隔离策略）',
            });
            return { endOffset: frameEnd, acceptedEnvelope: null, physicalFault: false };
        }
        const event = registerTamper({
            boothId: reference?.boothId ?? record?.boothId ?? 'UNKNOWN',
            reference,
            record,
            code,
            message: verdict.failureMessage ?? '帧认证失败',
            startOffset: offset,
            endOffset: frameEnd,
            authSeq: reference?.authSeq ?? null,
        });
        quarantine.recordQuarantinedFrame(event.eventId, source, { start: offset, end: frameEnd }, reference, code);
        return { endOffset: frameEnd, acceptedEnvelope: null, physicalFault: false };
    };
    try {
        containerHeader = (0, frameCodec_2.decodeContainerHeader)(source, 0);
        cursor = constants_1.SVAR_HEADER_BYTES;
    }
    catch (err) {
        const failure = toCodecFailure(err, 0);
        if (!resyncOnCorruption || source.byteLength < constants_1.STBF_HEADER_BYTES) {
            corruptSpans.push(buildCorruptDiagnostic(source, 0, source.byteLength, failure.code, failure.message, false, null));
            return {
                archiveSha256, totalBytes: source.byteLength, containerHeader: null, frames: [],
                corruptSpans, decoyCandidatesRejected: 0, resyncCount: 0,
                unrecoveredBytes: source.byteLength, isClean: false,
                tamperEvents: quarantine?.getEvents() ?? [], quarantinedFrames: quarantine?.getQuarantinedFrames() ?? [],
                policyRejections,
            };
        }
        const headerRecovery = searchForwardResync(source, 0, 0, budget, strictDualFrameLookahead, authContext);
        decoyCandidatesRejected += headerRecovery.decoysRejected;
        if (!headerRecovery.recoveredEnvelope) {
            corruptSpans.push(buildCorruptDiagnostic(source, 0, source.byteLength, failure.code, failure.message, false, null));
            return {
                archiveSha256, totalBytes: source.byteLength, containerHeader: null, frames: [],
                corruptSpans, decoyCandidatesRejected, resyncCount: 0,
                unrecoveredBytes: source.byteLength, isClean: false,
                tamperEvents: quarantine?.getEvents() ?? [], quarantinedFrames: quarantine?.getQuarantinedFrames() ?? [],
                policyRejections,
            };
        }
        const recovered = headerRecovery.recoveredEnvelope;
        markPhysicalFault(0, recovered.startOffset, failure.code, failure.message, true, recovered.startOffset);
        resyncCount += 1;
        frames.push(recovered);
        if (recovered.authReference) {
            const key = sequenceKey(recovered.record.boothId, recovered.authReference.keySlotId, recovered.authReference.keyGeneration, recovered.authReference.authBatchId);
            sequences.set(key, { batchId: recovered.authReference.authBatchId, lastSeq: recovered.authReference.authSeq, resyncBaselinePending: false });
        }
        cursor = recovered.endOffset;
    }
    while (cursor < source.byteLength) {
        if (authContext && hmacFramesProcessed >= budget.maxHmacFramesPerArchive) {
            unrecoveredBytes += source.byteLength - cursor;
            corruptSpans.push(buildCorruptDiagnostic(source, cursor, source.byteLength, 'FRAME_COUNT_EXCEEDED', `认证验签帧数达到预算上限 ${budget.maxHmacFramesPerArchive}`, false, null));
            break;
        }
        if (frames.length >= budget.maxFramesPerArchive) {
            unrecoveredBytes += source.byteLength - cursor;
            corruptSpans.push(buildCorruptDiagnostic(source, cursor, source.byteLength, 'FRAME_COUNT_EXCEEDED', `已解码帧数达到上限 ${budget.maxFramesPerArchive}`, false, null));
            break;
        }
        try {
            const outcome = processFrameAt(cursor, frames.length);
            if (authContext)
                hmacFramesProcessed += 1;
            if (outcome.acceptedEnvelope)
                frames.push(outcome.acceptedEnvelope);
            cursor = outcome.endOffset;
        }
        catch (err) {
            const faultStart = cursor;
            const failure = toCodecFailure(err, faultStart);
            if (!resyncOnCorruption || source.byteLength - (faultStart + 1) < constants_1.STBF_HEADER_BYTES) {
                unrecoveredBytes += source.byteLength - faultStart;
                corruptSpans.push(buildCorruptDiagnostic(source, faultStart, source.byteLength, failure.code, failure.message, false, null));
                break;
            }
            const outcome = searchForwardResync(source, faultStart + 1, frames.length, budget, strictDualFrameLookahead, authContext);
            decoyCandidatesRejected += outcome.decoysRejected;
            if (!outcome.recoveredEnvelope) {
                unrecoveredBytes += source.byteLength - faultStart;
                corruptSpans.push(buildCorruptDiagnostic(source, faultStart, source.byteLength, failure.code, failure.message, false, null));
                break;
            }
            const recovered = outcome.recoveredEnvelope;
            markPhysicalFault(faultStart, recovered.startOffset, failure.code, failure.message, true, recovered.startOffset);
            resyncCount += 1;
            frames.push(recovered);
            if (recovered.authReference) {
                const key = sequenceKey(recovered.record.boothId, recovered.authReference.keySlotId, recovered.authReference.keyGeneration, recovered.authReference.authBatchId);
                const tracker = sequences.get(key);
                if (tracker) {
                    tracker.lastSeq = recovered.authReference.authSeq;
                    tracker.resyncBaselinePending = false;
                }
                else {
                    sequences.set(key, { batchId: recovered.authReference.authBatchId, lastSeq: recovered.authReference.authSeq, resyncBaselinePending: false });
                }
            }
            cursor = recovered.endOffset;
        }
    }
    void lastPhysicalFaultEnd;
    return {
        archiveSha256,
        totalBytes: source.byteLength,
        containerHeader,
        frames,
        corruptSpans,
        decoyCandidatesRejected,
        resyncCount,
        unrecoveredBytes,
        isClean: containerHeader !== null && corruptSpans.length === 0 && (quarantine ? quarantine.getEvents().length === 0 : true),
        tamperEvents: quarantine?.getEvents() ?? [],
        quarantinedFrames: quarantine?.getQuarantinedFrames() ?? [],
        policyRejections,
    };
}
