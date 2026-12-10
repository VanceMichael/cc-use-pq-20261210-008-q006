"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.DEFAULT_DECODE_BUDGET = exports.WireCodecError = exports.CODE_TO_OPERATION = exports.OPERATION_TO_CODE = exports.CODE_TO_TRUST_LEVEL = exports.TRUST_LEVEL_TO_CODE = exports.TLV_TAG_REAUTH_MIGRATION_SLOT = exports.TLV_TAG_ORIGIN_KEY_GENERATION = exports.TLV_TAG_ORIGIN_KEY_SLOT = exports.TLV_TAG_ORIGIN_TRUST_LEVEL = exports.TLV_TAG_SOURCE_OFFSET = exports.TLV_TAG_UPGRADED_FROM_V1 = exports.TLV_TAG_TERMINAL_REV = exports.TLV_TAG_MERCHANT_CODE = exports.TLV_TAG_OPERATOR_BADGE = exports.TLV_WIRE_BYTES = exports.TLV_WIRE_UINT32 = exports.TLV_WIRE_UTF8 = exports.V1_BITMAP_KNOWN_MASK = exports.V1_BITMAP_SEALED_COUNT = exports.V1_BITMAP_NOTE_TEXT = exports.V1_BITMAP_DISCOUNT_CENTS = exports.V1_BITMAP_PERK_CODE = exports.V1_BITMAP_SEAT_ZONE = exports.AUTH_TRAILER_OVERHEAD_BYTES = exports.AUTH_TRAILER_MAX_BYTES = exports.AUTH_TRAILER_MAX_BOOTH_ID_BYTES = exports.AUTH_TRAILER_FIXED_BYTES = exports.AUTH_TRAILER_METADATA_BYTES = exports.AUTH_TAG_BYTES = exports.AUTH_TRAILER_VERSION = exports.AUTH_TRAILER_MAGIC_U32 = exports.AUTH_TRAILER_MAGIC_BYTES = exports.FRAME_KNOWN_BITS_MASK_V3 = exports.FRAME_KNOWN_BITS_MASK = exports.FRAME_FLAG_AUTHENTICATED = exports.FRAME_FLAG_HAS_EXT = exports.FRAME_FLAG_COMPRESSED = exports.FRAME_OP_MASK = exports.LZ_STREAM_MAGIC_BYTE = exports.STBF_HEADER_BYTES = exports.STBF_MAGIC_U32 = exports.STBF_MAGIC_BYTES = exports.SVAR_HEADER_BYTES = exports.SVAR_MAGIC_U32 = exports.SVAR_MAGIC_BYTES = void 0;
exports.resolveDecodeBudget = resolveDecodeBudget;
exports.decodeStrictUtf8 = decodeStrictUtf8;
exports.isTransportProvenanceTag = isTransportProvenanceTag;
exports.validateStubRecordDomain = validateStubRecordDomain;
const node_util_1 = require("node:util");
exports.SVAR_MAGIC_BYTES = Buffer.from([0x53, 0x56, 0x41, 0x52]);
exports.SVAR_MAGIC_U32 = 0x53564152;
exports.SVAR_HEADER_BYTES = 16;
exports.STBF_MAGIC_BYTES = Buffer.from([0x53, 0x54, 0x42, 0x46]);
exports.STBF_MAGIC_U32 = 0x53544246;
exports.STBF_HEADER_BYTES = 24;
exports.LZ_STREAM_MAGIC_BYTE = 0xa5;
exports.FRAME_OP_MASK = 0x0f;
exports.FRAME_FLAG_COMPRESSED = 0x10;
exports.FRAME_FLAG_HAS_EXT = 0x20;
/**
 * STBF v3 认证帧标志位。低 6 位与 v1/v2 完全兼容，额外置位 0x40 表示
 * 帧体之后紧随一个 HMAC-SHA256 认证尾段。
 */
exports.FRAME_FLAG_AUTHENTICATED = 0x40;
exports.FRAME_KNOWN_BITS_MASK = 0x3f;
exports.FRAME_KNOWN_BITS_MASK_V3 = 0x7f;
/**
 * 认证尾段（位于 STBF 帧体之后）：
 *   magic(4) | version(1) | boothIdLen(1) | boothId(L) |
 *   keySlotId(2) | keyGeneration(4) | authBatchId(4) | authSeq(4) | tag(32)
 * 标签覆盖范围恰为帧起点至标签前的全部连续字节（帧头 + 帧体 + 尾段元数据）。
 */
exports.AUTH_TRAILER_MAGIC_BYTES = Buffer.from([0x53, 0x56, 0x41, 0x55]);
exports.AUTH_TRAILER_MAGIC_U32 = 0x53564155;
exports.AUTH_TRAILER_VERSION = 1;
exports.AUTH_TAG_BYTES = 32;
exports.AUTH_TRAILER_METADATA_BYTES = 18;
exports.AUTH_TRAILER_FIXED_BYTES = exports.AUTH_TRAILER_METADATA_BYTES + exports.AUTH_TAG_BYTES;
exports.AUTH_TRAILER_MAX_BOOTH_ID_BYTES = 64;
/** 协议上限：4(magic)+1(ver)+1(len)+L+14(元数据)+32(tag)。 */
exports.AUTH_TRAILER_MAX_BYTES = exports.AUTH_TRAILER_FIXED_BYTES + exports.AUTH_TRAILER_MAX_BOOTH_ID_BYTES;
/** 除魔数与标签外的尾段固定开销：ver(1)+len(1)+slot(2)+gen(4)+batch(4)+seq(4)。 */
exports.AUTH_TRAILER_OVERHEAD_BYTES = 6 + 14 + exports.AUTH_TAG_BYTES;
exports.V1_BITMAP_SEAT_ZONE = 0x01;
exports.V1_BITMAP_PERK_CODE = 0x02;
exports.V1_BITMAP_DISCOUNT_CENTS = 0x04;
exports.V1_BITMAP_NOTE_TEXT = 0x08;
exports.V1_BITMAP_SEALED_COUNT = 0x10;
exports.V1_BITMAP_KNOWN_MASK = 0x1f;
exports.TLV_WIRE_UTF8 = 1;
exports.TLV_WIRE_UINT32 = 2;
exports.TLV_WIRE_BYTES = 3;
exports.TLV_TAG_OPERATOR_BADGE = 0x01;
exports.TLV_TAG_MERCHANT_CODE = 0x02;
exports.TLV_TAG_TERMINAL_REV = 0x03;
exports.TLV_TAG_UPGRADED_FROM_V1 = 0x10;
exports.TLV_TAG_SOURCE_OFFSET = 0x11;
exports.TLV_TAG_ORIGIN_TRUST_LEVEL = 0x12;
exports.TLV_TAG_ORIGIN_KEY_SLOT = 0x13;
exports.TLV_TAG_ORIGIN_KEY_GENERATION = 0x14;
exports.TLV_TAG_REAUTH_MIGRATION_SLOT = 0x15;
exports.TRUST_LEVEL_TO_CODE = {
    HARDWARE_HMAC_VERIFIED: 1,
    RETIRED_KEY_HMAC_VERIFIED: 2,
    UNSIGNED_V1_ACCEPTED: 3,
    UPGRADED_REAUTHENTICATED: 4,
    UNTRUSTED: 0,
};
exports.CODE_TO_TRUST_LEVEL = {
    0: 'UNTRUSTED',
    1: 'HARDWARE_HMAC_VERIFIED',
    2: 'RETIRED_KEY_HMAC_VERIFIED',
    3: 'UNSIGNED_V1_ACCEPTED',
    4: 'UPGRADED_REAUTHENTICATED',
};
exports.OPERATION_TO_CODE = {
    ISSUE_STUB: 1,
    REDEEM_PERK: 2,
    AMEND_NOTE: 3,
    CHECKPOINT_SEAL: 4,
};
exports.CODE_TO_OPERATION = {
    1: 'ISSUE_STUB',
    2: 'REDEEM_PERK',
    3: 'AMEND_NOTE',
    4: 'CHECKPOINT_SEAL',
};
class WireCodecError extends Error {
    code;
    byteOffset;
    constructor(code, message, byteOffset = 0) {
        super(`[${code}@${byteOffset}] ${message}`);
        this.name = 'WireCodecError';
        this.code = code;
        this.byteOffset = byteOffset;
    }
}
exports.WireCodecError = WireCodecError;
exports.DEFAULT_DECODE_BUDGET = {
    maxArchiveBytes: 4 * 1024 * 1024,
    maxFrameCompressedBytes: 32 * 1024,
    maxFrameUncompressedBytes: 64 * 1024,
    maxExpansionRatio: 16,
    expansionGraceBytes: 96,
    maxVarintBits: 28,
    maxSlidingWindowBytes: 8 * 1024,
    maxRecoveryScanBytes: 16 * 1024,
    maxFramesPerArchive: 10_000,
    maxTlvCount: 16,
    maxStringFieldBytes: 512,
    maxAuthTrailerBytes: 4 + 1 + 1 + exports.AUTH_TRAILER_MAX_BOOTH_ID_BYTES + exports.AUTH_TRAILER_FIXED_BYTES,
    maxHmacFramesPerArchive: 10_000,
};
function resolveDecodeBudget(overrides) {
    return overrides ? { ...exports.DEFAULT_DECODE_BUDGET, ...overrides } : exports.DEFAULT_DECODE_BUDGET;
}
const STRICT_UTF8_DECODER = new node_util_1.TextDecoder('utf-8', { fatal: true });
const ASCII_IDENT_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_.:/-]{1,63}$/;
const MAX_DISCOUNT_CENTS = 5_000_000;
function decodeStrictUtf8(source, byteOffset, maxBytes) {
    if (source.byteLength > maxBytes) {
        throw new WireCodecError('PAYLOAD_MALFORMED_FIELD', `文本长度 ${source.byteLength} 超出上限 ${maxBytes}`, byteOffset);
    }
    try {
        const decoded = STRICT_UTF8_DECODER.decode(source);
        if (decoded.includes('\u0000')) {
            throw new WireCodecError('PAYLOAD_MALFORMED_FIELD', '文本字段禁止包含空字符 NUL', byteOffset);
        }
        return decoded;
    }
    catch (err) {
        if (err instanceof WireCodecError)
            throw err;
        throw new WireCodecError('PAYLOAD_INVALID_UTF8', '检测到非法 UTF-8 字节序列', byteOffset);
    }
}
function isTransportProvenanceTag(tag) {
    return tag >= 0x10 && tag <= 0x1f;
}
function validateStubRecordDomain(record, budget, byteOffset = 0) {
    if (!ASCII_IDENT_PATTERN.test(record.boothId)) {
        throw new WireCodecError('PAYLOAD_DOMAIN_CONSTRAINT', `非法服务台标识: ${record.boothId}`, byteOffset);
    }
    if (!Number.isInteger(record.recordSeq) || record.recordSeq < 1 || record.recordSeq > 0xffffffff) {
        throw new WireCodecError('PAYLOAD_DOMAIN_CONSTRAINT', `非法帧内序号: ${record.recordSeq}`, byteOffset);
    }
    if (!ASCII_IDENT_PATTERN.test(record.stubSerial)) {
        throw new WireCodecError('PAYLOAD_DOMAIN_CONSTRAINT', `非法票根序列号: ${record.stubSerial}`, byteOffset);
    }
    if (!Number.isInteger(record.eventTimestampSec) || record.eventTimestampSec < 0 || record.eventTimestampSec > 0xffffffff) {
        throw new WireCodecError('PAYLOAD_DOMAIN_CONSTRAINT', `非法事件时间戳: ${record.eventTimestampSec}`, byteOffset);
    }
    if (record.operation === 'REDEEM_PERK') {
        if (!record.perkCode || !ASCII_IDENT_PATTERN.test(record.perkCode)) {
            throw new WireCodecError('PAYLOAD_DOMAIN_CONSTRAINT', '权益核销记录必须包含合法 perkCode', byteOffset);
        }
        if (record.discountCents === undefined || !Number.isInteger(record.discountCents) || record.discountCents <= 0 || record.discountCents > MAX_DISCOUNT_CENTS) {
            throw new WireCodecError('PAYLOAD_DOMAIN_CONSTRAINT', '权益核销记录必须包含正整数优惠分值且不超过上限', byteOffset);
        }
    }
    if (record.discountCents !== undefined && (!Number.isInteger(record.discountCents) || record.discountCents < 0 || record.discountCents > MAX_DISCOUNT_CENTS)) {
        throw new WireCodecError('PAYLOAD_DOMAIN_CONSTRAINT', `优惠金额越界: ${record.discountCents}`, byteOffset);
    }
    if (record.operation === 'AMEND_NOTE' && (!record.noteText || record.noteText.trim().length === 0)) {
        throw new WireCodecError('PAYLOAD_DOMAIN_CONSTRAINT', '备注订正记录必须提供非空备注内容', byteOffset);
    }
    if (record.operation === 'CHECKPOINT_SEAL' && (record.sealedCount === undefined || !Number.isInteger(record.sealedCount) || record.sealedCount < 1 || record.sealedCount > budget.maxFramesPerArchive)) {
        throw new WireCodecError('PAYLOAD_DOMAIN_CONSTRAINT', '批次封口记录必须包含合法的已封口计数', byteOffset);
    }
    if (record.noteText !== undefined && Buffer.byteLength(record.noteText, 'utf8') > budget.maxStringFieldBytes) {
        throw new WireCodecError('PAYLOAD_MALFORMED_FIELD', '备注文本字节长度超出预算上限', byteOffset);
    }
    if (record.seatZone !== undefined && (record.seatZone.length === 0 || Buffer.byteLength(record.seatZone, 'utf8') > budget.maxStringFieldBytes)) {
        throw new WireCodecError('PAYLOAD_MALFORMED_FIELD', '观赛分区字段为空或超出长度预算', byteOffset);
    }
    if (record.extensions && record.extensions.length > budget.maxTlvCount) {
        throw new WireCodecError('PAYLOAD_TLV_COUNT_EXCEEDED', `扩展 TLV 数量 ${record.extensions.length} 超出上限 ${budget.maxTlvCount}`, byteOffset);
    }
}
