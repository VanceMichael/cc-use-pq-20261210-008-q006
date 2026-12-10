"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.TamperQuarantine = void 0;
exports.isHistoricalRetiredFrame = isHistoricalRetiredFrame;
exports.assertQuarantineConfigured = assertQuarantineConfigured;
const constants_1 = require("../protocol/constants");
const checksum_1 = require("../protocol/checksum");
/**
 * 按“服务台 + 密钥代次”维度的故障域隔离封锁表。
 *
 * 封锁从违规认证序号起生效：同一代次中序号更小、且位于旧密钥退役截止序号之前的
 * 历史合规帧仍可正常验签结算；其他服务台不受牵连。
 */
class TamperQuarantine {
    blocks = [];
    events = [];
    quarantined = [];
    nextEventId = 1;
    static matches(block, input) {
        if (block.boothId !== input.boothId)
            return false;
        if (block.scope === 'BOOTH') {
            return block.blockedFromAuthSeq === null || input.authSeq === null || input.authSeq >= block.blockedFromAuthSeq;
        }
        // 篡改影响范围是“服务台 + 密钥代次”：同代次在途/后续帧全部冻结，
        // 但更早代次（历史退役密钥）与同台新代次不受牵连。
        if (block.keyGeneration !== null && block.keyGeneration !== input.keyGeneration)
            return false;
        if (block.blockedFromAuthSeq === null)
            return true;
        if (input.authSeq === null)
            return true;
        return input.authSeq >= block.blockedFromAuthSeq;
    }
    check(input) {
        let matched = null;
        for (const block of this.blocks) {
            if (!TamperQuarantine.matches(block, input))
                continue;
            if (!matched || (block.scope === 'BOOTH' && matched.scope !== 'BOOTH'))
                matched = block;
        }
        if (!matched) {
            return { blocked: false, eventId: null, reasonCode: 'AUTH_POLICY_REJECTED', boothWide: false };
        }
        return {
            blocked: true,
            eventId: matched.eventId,
            reasonCode: 'AUTH_POLICY_REJECTED',
            boothWide: matched.scope === 'BOOTH',
        };
    }
    hasBoothWideBlock(boothId) {
        return this.blocks.some((block) => block.scope === 'BOOTH' && block.boothId === boothId);
    }
    /** 旧密钥退役截止序号之前的合规历史帧可豁免仅由跨台/未知槽触发的服务台级封锁。 */
    allowsHistoricalRetiredFrame(input) {
        if (!this.hasBoothWideBlock(input.boothId))
            return false;
        // 只有“验签通过且由已退役旧密钥签发”的历史帧才享豁免；
        // 在役硬件密钥帧不能借服务台级封锁的空档继续入账。
        if (input.trustLevel !== undefined && input.trustLevel !== 'RETIRED_KEY_HMAC_VERIFIED')
            return false;
        // 若该帧同时命中更精确的代次封锁，则仍需冻结。
        return !this.blocks.some((block) => block.scope === 'KEY_GENERATION'
            && block.boothId === input.boothId
            && block.keyGeneration === input.keyGeneration
            && TamperQuarantine.matches(block, input));
    }
    registerTamper(input) {
        const event = {
            eventId: this.nextEventId,
            boothId: input.boothId,
            keySlotId: input.keySlotId,
            keyGeneration: input.keyGeneration,
            authBatchId: input.authBatchId,
            authSeq: input.authSeq,
            scope: input.scope,
            blockedFromAuthSeq: input.blockedFromAuthSeq,
            code: input.code,
            message: input.message,
            frameStartOffset: input.frameStartOffset,
            frameEndOffset: input.frameEndOffset,
            rawSha256: (0, checksum_1.sha256Hex)(input.source, input.frameStartOffset, input.frameEndOffset),
            hexPreview: (0, checksum_1.hexSlicePreview)(input.source, input.frameStartOffset, input.frameEndOffset, 32),
            sequenceContext: input.sequenceContext ?? '',
            detectedAtOrder: this.nextEventId,
        };
        this.nextEventId += 1;
        this.events.push(event);
        // 同一作用域只保留最早的封锁证据；后续同类事件仅追加诊断，不覆盖更严下限。
        const existing = this.blocks.find((block) => block.scope === input.scope
            && block.boothId === input.boothId
            && block.keySlotId === input.keySlotId
            && block.keyGeneration === input.keyGeneration);
        if (!existing) {
            this.blocks.push({
                boothId: input.boothId,
                keySlotId: input.keySlotId,
                keyGeneration: input.keyGeneration,
                blockedFromAuthSeq: input.blockedFromAuthSeq,
                scope: input.scope,
                eventId: event.eventId,
            });
        }
        return event;
    }
    recordQuarantinedFrame(eventId, source, offset, reference, reasonCode = 'AUTH_QUARANTINE_ACTIVE') {
        const evidence = {
            eventId,
            boothId: reference?.boothId ?? 'UNKNOWN',
            keySlotId: reference?.keySlotId ?? null,
            keyGeneration: reference?.keyGeneration ?? null,
            authBatchId: reference?.authBatchId ?? null,
            authSeq: reference?.authSeq ?? null,
            startOffset: offset.start,
            endOffset: offset.end,
            rawSha256: (0, checksum_1.sha256Hex)(source, offset.start, offset.end),
            reasonCode,
            classification: 'QUARANTINED_TAMPER',
        };
        this.quarantined.push(evidence);
        return evidence;
    }
    getEvents() {
        return [...this.events];
    }
    getQuarantinedFrames() {
        return [...this.quarantined];
    }
    snapshot() {
        return {
            events: [...this.events],
            quarantinedFrames: [...this.quarantined],
            blockedScopes: this.blocks.map((block) => ({ ...block })),
        };
    }
}
exports.TamperQuarantine = TamperQuarantine;
/**
 * 判断“旧密钥退役截止序号之前的合规历史帧”是否应豁免污染服务台封锁。
 * 该豁免仅适用于验签通过、密钥槽状态为 RETIRED 且序号不超过退役截止的帧。
 */
function isHistoricalRetiredFrame(trustLevel, reference, retiredAtSeq) {
    if (trustLevel !== 'RETIRED_KEY_HMAC_VERIFIED' || !reference || retiredAtSeq === null)
        return false;
    return reference.authSeq <= retiredAtSeq;
}
function assertQuarantineConfigured(quarantine) {
    if (!quarantine)
        throw new constants_1.WireCodecError('AUTH_POLICY_REJECTED', '未配置篡改封锁表');
    return quarantine;
}
