import { TextDecoder } from 'node:util';

export const SVAR_MAGIC_BYTES = Buffer.from([0x53, 0x56, 0x41, 0x52]);
export const SVAR_MAGIC_U32 = 0x53564152;
export const SVAR_HEADER_BYTES = 16;

export const STBF_MAGIC_BYTES = Buffer.from([0x53, 0x54, 0x42, 0x46]);
export const STBF_MAGIC_U32 = 0x53544246;
export const STBF_HEADER_BYTES = 24;

export const LZ_STREAM_MAGIC_BYTE = 0xa5;
export type SupportedWireVersion = 1 | 2 | 3;
export type SupportedContainerVersion = 1 | 2;

export const FRAME_OP_MASK = 0x0f;
export const FRAME_FLAG_COMPRESSED = 0x10;
export const FRAME_FLAG_HAS_EXT = 0x20;
/**
 * STBF v3 认证帧标志位。低 6 位与 v1/v2 完全兼容，额外置位 0x40 表示
 * 帧体之后紧随一个 HMAC-SHA256 认证尾段。
 */
export const FRAME_FLAG_AUTHENTICATED = 0x40;
export const FRAME_KNOWN_BITS_MASK = 0x3f;
export const FRAME_KNOWN_BITS_MASK_V3 = 0x7f;

/**
 * 认证尾段（位于 STBF 帧体之后）：
 *   magic(4) | version(1) | boothIdLen(1) | boothId(L) |
 *   keySlotId(2) | keyGeneration(4) | authBatchId(4) | authSeq(4) | tag(32)
 * 标签覆盖范围恰为帧起点至标签前的全部连续字节（帧头 + 帧体 + 尾段元数据）。
 */
export const AUTH_TRAILER_MAGIC_BYTES = Buffer.from([0x53, 0x56, 0x41, 0x55]);
export const AUTH_TRAILER_MAGIC_U32 = 0x53564155;
export const AUTH_TRAILER_VERSION = 1;
export const AUTH_TAG_BYTES = 32;
export const AUTH_TRAILER_METADATA_BYTES = 18;
export const AUTH_TRAILER_FIXED_BYTES = AUTH_TRAILER_METADATA_BYTES + AUTH_TAG_BYTES;
export const AUTH_TRAILER_MAX_BOOTH_ID_BYTES = 64;
/** 协议上限：4(magic)+1(ver)+1(len)+L+14(元数据)+32(tag)。 */
export const AUTH_TRAILER_MAX_BYTES = AUTH_TRAILER_FIXED_BYTES + AUTH_TRAILER_MAX_BOOTH_ID_BYTES;
/** 除魔数与标签外的尾段固定开销：ver(1)+len(1)+slot(2)+gen(4)+batch(4)+seq(4)。 */
export const AUTH_TRAILER_OVERHEAD_BYTES = 6 + 14 + AUTH_TAG_BYTES;

export const V1_BITMAP_SEAT_ZONE = 0x01;
export const V1_BITMAP_PERK_CODE = 0x02;
export const V1_BITMAP_DISCOUNT_CENTS = 0x04;
export const V1_BITMAP_NOTE_TEXT = 0x08;
export const V1_BITMAP_SEALED_COUNT = 0x10;
export const V1_BITMAP_KNOWN_MASK = 0x1f;

export const TLV_WIRE_UTF8 = 1;
export const TLV_WIRE_UINT32 = 2;
export const TLV_WIRE_BYTES = 3;

export const TLV_TAG_OPERATOR_BADGE = 0x01;
export const TLV_TAG_MERCHANT_CODE = 0x02;
export const TLV_TAG_TERMINAL_REV = 0x03;
export const TLV_TAG_UPGRADED_FROM_V1 = 0x10;
export const TLV_TAG_SOURCE_OFFSET = 0x11;
export const TLV_TAG_ORIGIN_TRUST_LEVEL = 0x12;
export const TLV_TAG_ORIGIN_KEY_SLOT = 0x13;
export const TLV_TAG_ORIGIN_KEY_GENERATION = 0x14;
export const TLV_TAG_REAUTH_MIGRATION_SLOT = 0x15;

/**
 * 每帧原始信任等级。升级重签时必须在受签名保护的溯源扩展中如实固化，
 * 严禁把历史未签名 v1 帧洗白为现场硬件直签等级。
 */
export type FrameTrustLevel =
  | 'HARDWARE_HMAC_VERIFIED'
  | 'RETIRED_KEY_HMAC_VERIFIED'
  | 'UNSIGNED_V1_ACCEPTED'
  | 'UPGRADED_REAUTHENTICATED'
  | 'UNTRUSTED';

export const TRUST_LEVEL_TO_CODE: Readonly<Record<FrameTrustLevel, number>> = {
  HARDWARE_HMAC_VERIFIED: 1,
  RETIRED_KEY_HMAC_VERIFIED: 2,
  UNSIGNED_V1_ACCEPTED: 3,
  UPGRADED_REAUTHENTICATED: 4,
  UNTRUSTED: 0,
};

export const CODE_TO_TRUST_LEVEL: Readonly<Record<number, FrameTrustLevel>> = {
  0: 'UNTRUSTED',
  1: 'HARDWARE_HMAC_VERIFIED',
  2: 'RETIRED_KEY_HMAC_VERIFIED',
  3: 'UNSIGNED_V1_ACCEPTED',
  4: 'UPGRADED_REAUTHENTICATED',
};

export type StubOperation = 'ISSUE_STUB' | 'REDEEM_PERK' | 'AMEND_NOTE' | 'CHECKPOINT_SEAL';

export const OPERATION_TO_CODE: Readonly<Record<StubOperation, number>> = {
  ISSUE_STUB: 1,
  REDEEM_PERK: 2,
  AMEND_NOTE: 3,
  CHECKPOINT_SEAL: 4,
};

export const CODE_TO_OPERATION: Readonly<Record<number, StubOperation>> = {
  1: 'ISSUE_STUB',
  2: 'REDEEM_PERK',
  3: 'AMEND_NOTE',
  4: 'CHECKPOINT_SEAL',
};

export type DecodeErrorCode =
  | 'CONTAINER_TRUNCATED' | 'CONTAINER_BAD_MAGIC' | 'CONTAINER_UNSUPPORTED_VERSION'
  | 'CONTAINER_HEADER_CRC_MISMATCH' | 'ARCHIVE_SIZE_EXCEEDED' | 'FRAME_COUNT_EXCEEDED'
  | 'FRAME_TRUNCATED_HEADER' | 'FRAME_BAD_MAGIC' | 'FRAME_UNSUPPORTED_VERSION'
  | 'FRAME_INVALID_FLAGS' | 'FRAME_HEADER_CRC_MISMATCH' | 'FRAME_TRUNCATED_BODY'
  | 'FRAME_PAYLOAD_CRC_MISMATCH' | 'BUDGET_COMPRESSED_SIZE_EXCEEDED'
  | 'BUDGET_UNCOMPRESSED_SIZE_EXCEEDED' | 'BUDGET_EXPANSION_RATIO_EXCEEDED'
  | 'BITSTREAM_BAD_MAGIC' | 'BITSTREAM_TRUNCATED' | 'BITSTREAM_VARINT_OVERFLOW'
  | 'BITSTREAM_VARINT_OVERLONG' | 'BITSTREAM_ZERO_OFFSET' | 'BITSTREAM_BACKREF_OOB'
  | 'BITSTREAM_PADDING_NONZERO' | 'BITSTREAM_LENGTH_MISMATCH'
  | 'PAYLOAD_MALFORMED_FIELD' | 'PAYLOAD_INVALID_UTF8' | 'PAYLOAD_TLV_TRUNCATED'
  | 'PAYLOAD_TLV_DUPLICATE_TAG' | 'PAYLOAD_TLV_COUNT_EXCEEDED' | 'PAYLOAD_DOMAIN_CONSTRAINT'
  | 'AUTH_TRAILER_MISSING' | 'AUTH_TRAILER_MALFORMED' | 'AUTH_TAG_MISMATCH'
  | 'AUTH_UNKNOWN_KEY_SLOT' | 'AUTH_KEY_BOOTH_SCOPE_MISMATCH' | 'AUTH_KEY_NOT_YET_EFFECTIVE'
  | 'AUTH_KEY_GENERATION_RETIRED' | 'AUTH_SEQ_REPLAYED' | 'AUTH_SEQ_OUT_OF_ORDER'
  | 'AUTH_BATCH_SCOPE_MISMATCH' | 'AUTH_STRICT_REQUIRED' | 'AUTH_POLICY_REJECTED'
  | 'AUTH_MIGRATION_TARGET_INVALID' | 'AUTH_MIGRATION_TRUST_SOURCE_MISSING'
  | 'AUTH_QUARANTINE_ACTIVE' | 'AUTH_SIGNATURE_INVALID';

export class WireCodecError extends Error {
  public readonly code: DecodeErrorCode;
  public readonly byteOffset: number;

  public constructor(code: DecodeErrorCode, message: string, byteOffset = 0) {
    super(`[${code}@${byteOffset}] ${message}`);
    this.name = 'WireCodecError';
    this.code = code;
    this.byteOffset = byteOffset;
  }
}

export interface DecodeBudget {
  readonly maxArchiveBytes: number;
  readonly maxFrameCompressedBytes: number;
  readonly maxFrameUncompressedBytes: number;
  readonly maxExpansionRatio: number;
  readonly expansionGraceBytes: number;
  readonly maxVarintBits: number;
  readonly maxSlidingWindowBytes: number;
  readonly maxRecoveryScanBytes: number;
  readonly maxFramesPerArchive: number;
  readonly maxTlvCount: number;
  readonly maxStringFieldBytes: number;
  readonly maxAuthTrailerBytes: number;
  readonly maxHmacFramesPerArchive: number;
}

export const DEFAULT_DECODE_BUDGET: DecodeBudget = {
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
  maxAuthTrailerBytes: 4 + 1 + 1 + AUTH_TRAILER_MAX_BOOTH_ID_BYTES + AUTH_TRAILER_FIXED_BYTES,
  maxHmacFramesPerArchive: 10_000,
};

export function resolveDecodeBudget(overrides?: Partial<DecodeBudget>): DecodeBudget {
  return overrides ? { ...DEFAULT_DECODE_BUDGET, ...overrides } : DEFAULT_DECODE_BUDGET;
}

export type ScalarTlvValue =
  | { readonly kind: 'utf8'; readonly value: string }
  | { readonly kind: 'uint32'; readonly value: number }
  | { readonly kind: 'bytes'; readonly value: Uint8Array };

export interface ScalarTlvEntry {
  readonly tag: number;
  readonly data: ScalarTlvValue;
}

export interface StubRecord {
  readonly boothId: string;
  readonly recordSeq: number;
  readonly operation: StubOperation;
  readonly stubSerial: string;
  readonly eventTimestampSec: number;
  readonly seatZone?: string;
  readonly perkCode?: string;
  readonly discountCents?: number;
  readonly noteText?: string;
  readonly sealedCount?: number;
  readonly extensions?: readonly ScalarTlvEntry[];
}

export interface ContainerHeader {
  readonly containerVersion: SupportedContainerVersion;
  readonly flags: number;
  readonly venueEpoch: number;
  readonly createdAtSec: number;
  readonly headerCrc16: number;
  /** 容器头标志位 0x01 表示本卷要求强制帧认证（缺省未签名帧将被拒绝）。 */
  readonly requiresAuthentication: boolean;
}

export interface WireFrameHeader {
  readonly frameVersion: SupportedWireVersion;
  readonly operation: StubOperation;
  readonly compressed: boolean;
  readonly hasExtensions: boolean;
  readonly authenticated: boolean;
  readonly recordSeq: number;
  readonly compressedLength: number;
  readonly uncompressedLength: number;
  readonly payloadCrc32c: number;
  readonly headerCrc16: number;
}

/** 通过认证尾段元数据解析出的密钥槽引用与批次内认证序号。 */
export interface FrameAuthReference {
  readonly trailerStartOffset: number;
  readonly trailerEndOffset: number;
  readonly authTrailerVersion: number;
  readonly boothId: string;
  readonly keySlotId: number;
  readonly keyGeneration: number;
  readonly authBatchId: number;
  readonly authSeq: number;
}

export type FrameAuthState =
  | 'UNSIGNED'
  | 'AUTHENTICATED'
  | 'AUTHENTICATED_RETIRED_KEY'
  | 'AUTH_FAILED';

export interface WireFrameEnvelope {
  readonly frameIndex: number;
  readonly startOffset: number;
  readonly endOffset: number;
  readonly frameVersion: SupportedWireVersion;
  readonly wasCompressed: boolean;
  readonly headerCrc16: number;
  readonly payloadCrc32c: number;
  readonly rawSha256: string;
  readonly logicalDigest: string;
  readonly record: StubRecord;
  /** 帧级认证状态：未签名 v1/v2 帧为 UNSIGNED，通过验签后为 AUTHENTICATED*。 */
  readonly authState: FrameAuthState;
  /** 认证尾段引用元数据；未签名帧为 null。 */
  readonly authReference: FrameAuthReference | null;
  /** 本帧解码时实际采用的信任等级（升级重签溯源依赖此值）。 */
  readonly trustLevel: FrameTrustLevel;
}

export interface CorruptSpanDiagnostic {
  readonly startOffset: number;
  readonly endOffset: number;
  readonly skippedBytes: number;
  readonly primaryErrorCode: DecodeErrorCode;
  readonly message: string;
  readonly resynced: boolean;
  readonly recoveredAtOffset: number | null;
  readonly rawSpanSha256: string;
  readonly hexPreview: string;
}

const STRICT_UTF8_DECODER = new TextDecoder('utf-8', { fatal: true });
const ASCII_IDENT_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_.:/-]{1,63}$/;
const MAX_DISCOUNT_CENTS = 5_000_000;

export function decodeStrictUtf8(source: Uint8Array, byteOffset: number, maxBytes: number): string {
  if (source.byteLength > maxBytes) {
    throw new WireCodecError('PAYLOAD_MALFORMED_FIELD', `文本长度 ${source.byteLength} 超出上限 ${maxBytes}`, byteOffset);
  }
  try {
    const decoded = STRICT_UTF8_DECODER.decode(source);
    if (decoded.includes('\u0000')) {
      throw new WireCodecError('PAYLOAD_MALFORMED_FIELD', '文本字段禁止包含空字符 NUL', byteOffset);
    }
    return decoded;
  } catch (err) {
    if (err instanceof WireCodecError) throw err;
    throw new WireCodecError('PAYLOAD_INVALID_UTF8', '检测到非法 UTF-8 字节序列', byteOffset);
  }
}

export function isTransportProvenanceTag(tag: number): boolean {
  return tag >= 0x10 && tag <= 0x1f;
}

export function validateStubRecordDomain(record: StubRecord, budget: DecodeBudget, byteOffset = 0): void {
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
