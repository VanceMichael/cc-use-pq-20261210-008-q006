"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.constantTimeEqual = constantTimeEqual;
exports.computeFrameHmac = computeFrameHmac;
exports.buildAuthTrailer = buildAuthTrailer;
exports.parseAuthTrailerAt = parseAuthTrailerAt;
exports.verifyFrameHmac = verifyFrameHmac;
exports.signRecordRegion = signRecordRegion;
exports.authFailureCodeFromLookup = authFailureCodeFromLookup;
exports.recordBoothMatchesAuth = recordBoothMatchesAuth;
const node_crypto_1 = require("node:crypto");
const constants_1 = require("../protocol/constants");
/**
 * 常量时间字节比较。无论首个差异出现位置如何，耗时只与长度相关；
 * 因此不会因标签前缀匹配长短产生时序短路差异。
 */
function constantTimeEqual(left, right) {
    const maxLength = Math.max(left.byteLength, right.byteLength);
    const lengthMismatch = left.byteLength ^ right.byteLength;
    let diff = 0;
    for (let idx = 0; idx < maxLength; idx += 1) {
        const l = idx < left.byteLength ? left[idx] : 0;
        const r = idx < right.byteLength ? right[idx] : 0;
        diff |= l ^ r;
    }
    return lengthMismatch === 0 && diff === 0;
}
/**
 * 计算帧级 HMAC-SHA256。覆盖范围恰为帧起点至标签前全部字节，
 * 包括帧头、帧体与认证尾段元数据；标签本身不参与计算。
 */
function computeFrameHmac(secret, signedRegion, context) {
    const hmac = (0, node_crypto_1.createHmac)('sha256', secret);
    if (context?.boothId !== undefined) {
        hmac.update(Buffer.from([0x01]));
        hmac.update(Buffer.from(context.boothId, 'utf8'));
        const slot = Buffer.alloc(2);
        slot.writeUInt16BE((context.keySlotId ?? 0) & 0xffff, 0);
        const generation = Buffer.alloc(4);
        generation.writeUInt32BE((context.keyGeneration ?? 0) >>> 0, 0);
        hmac.update(slot);
        hmac.update(generation);
    }
    hmac.update(signedRegion);
    return hmac.digest();
}
function buildAuthTrailer(input, tag) {
    const boothBytes = Buffer.from(input.boothId, 'utf8');
    if (boothBytes.byteLength < 1 || boothBytes.byteLength > constants_1.AUTH_TRAILER_MAX_BOOTH_ID_BYTES) {
        throw new constants_1.WireCodecError('AUTH_TRAILER_MALFORMED', `认证尾段服务台标识长度 ${boothBytes.byteLength} 越界`);
    }
    if (tag.byteLength !== constants_1.AUTH_TAG_BYTES) {
        throw new constants_1.WireCodecError('AUTH_TRAILER_MALFORMED', `HMAC 标签长度必须为 ${constants_1.AUTH_TAG_BYTES} 字节`);
    }
    const header = Buffer.alloc(6);
    constants_1.AUTH_TRAILER_MAGIC_BYTES.copy(header, 0);
    header.writeUInt8(constants_1.AUTH_TRAILER_VERSION, 4);
    header.writeUInt8(boothBytes.byteLength, 5);
    const meta = Buffer.alloc(14);
    meta.writeUInt16BE(input.keySlotId & 0xffff, 0);
    meta.writeUInt32BE(input.keyGeneration >>> 0, 2);
    meta.writeUInt32BE(input.authBatchId >>> 0, 6);
    meta.writeUInt32BE(input.authSeq >>> 0, 10);
    return Buffer.concat([header, boothBytes, meta, Buffer.from(tag)]);
}
/**
 * 从 `offset` 位置解析认证尾段（该位置应紧邻 STBF 帧体之后）。
 * 只读取固定小结构，天然有界；畸形或截断一律抛出 WireCodecError。
 */
function parseAuthTrailerAt(source, offset, frameEnd, maxTrailerBytes) {
    const remaining = frameEnd - offset;
    if (remaining < constants_1.AUTH_TRAILER_FIXED_BYTES + 4) {
        throw new constants_1.WireCodecError('AUTH_TRAILER_MISSING', `认证标志已置位但剩余字节 ${remaining} 不足以容纳认证尾段`, offset);
    }
    // 只允许在协议上限的有界窗口内读取，超出部分属于后续帧且绝不触碰，
    // 从而既维持有界内存，也避免被伪造尾段长度诱导越界读取。
    const boundedBytes = Math.min(remaining, maxTrailerBytes);
    const view = Buffer.from(source.buffer, source.byteOffset + offset, boundedBytes);
    if (view.readUInt32BE(0) !== constants_1.AUTH_TRAILER_MAGIC_U32) {
        throw new constants_1.WireCodecError('AUTH_TRAILER_MISSING', '认证尾段魔数不是 SVAU', offset);
    }
    const version = view.readUInt8(4);
    if (version !== constants_1.AUTH_TRAILER_VERSION) {
        throw new constants_1.WireCodecError('AUTH_TRAILER_MALFORMED', `不支持的认证尾段版本 ${version}`, offset);
    }
    const boothIdLen = view.readUInt8(5);
    if (boothIdLen < 1 || boothIdLen > constants_1.AUTH_TRAILER_MAX_BOOTH_ID_BYTES) {
        throw new constants_1.WireCodecError('AUTH_TRAILER_MALFORMED', `认证尾段服务台标识长度 ${boothIdLen} 非法`, offset);
    }
    const expectedTrailerBytes = 6 + boothIdLen + 14 + constants_1.AUTH_TAG_BYTES;
    if (remaining < expectedTrailerBytes || boundedBytes < expectedTrailerBytes) {
        throw new constants_1.WireCodecError('AUTH_TRAILER_MALFORMED', `认证尾段声明长度 ${expectedTrailerBytes} 超出剩余字节 ${remaining}`, offset);
    }
    if (expectedTrailerBytes > maxTrailerBytes) {
        throw new constants_1.WireCodecError('AUTH_TRAILER_MALFORMED', `认证尾段声明长度 ${expectedTrailerBytes} 超出预算上限 ${maxTrailerBytes}`, offset);
    }
    // 尾段长度自描述；其后的字节属于后续帧，不能视为本帧脏数据。
    const boothBytes = view.subarray(6, 6 + boothIdLen);
    let boothId;
    try {
        boothId = new TextDecoder('utf-8', { fatal: true }).decode(boothBytes);
    }
    catch {
        throw new constants_1.WireCodecError('AUTH_TRAILER_MALFORMED', '认证尾段服务台标识非法 UTF-8', offset);
    }
    const metaStart = 6 + boothIdLen;
    const keySlotId = view.readUInt16BE(metaStart);
    const keyGeneration = view.readUInt32BE(metaStart + 2);
    const authBatchId = view.readUInt32BE(metaStart + 6);
    const authSeq = view.readUInt32BE(metaStart + 10);
    const tag = Uint8Array.from(view.subarray(metaStart + 14, metaStart + 14 + constants_1.AUTH_TAG_BYTES));
    if (tag.byteLength !== constants_1.AUTH_TAG_BYTES) {
        throw new constants_1.WireCodecError('AUTH_TRAILER_MALFORMED', '认证尾段标签截断', offset);
    }
    return {
        reference: {
            trailerStartOffset: offset,
            trailerEndOffset: offset + expectedTrailerBytes,
            authTrailerVersion: version,
            boothId,
            keySlotId,
            keyGeneration,
            authBatchId,
            authSeq,
        },
        tag,
    };
}
function verifyFrameHmac(args) {
    const actual = computeFrameHmac(args.secret, args.signedRegion, args.context);
    return constantTimeEqual(actual, args.expectedTag);
}
/**
 * 给定记录与认证元数据生成签名标签（供编码器与迁移重签复用）。
 */
function signRecordRegion(secret, signedRegion, input) {
    return computeFrameHmac(secret, signedRegion, {
        boothId: input.boothId,
        keySlotId: input.keySlotId,
        keyGeneration: input.keyGeneration,
    });
}
function authFailureCodeFromLookup(failure) {
    switch (failure) {
        case 'UNKNOWN_SLOT': return 'AUTH_UNKNOWN_KEY_SLOT';
        case 'BOOTH_MISMATCH': return 'AUTH_KEY_BOOTH_SCOPE_MISMATCH';
        case 'NOT_YET_EFFECTIVE': return 'AUTH_KEY_NOT_YET_EFFECTIVE';
        default: return 'AUTH_KEY_GENERATION_RETIRED';
    }
}
function recordBoothMatchesAuth(record, reference) {
    return record.boothId === reference.boothId;
}
