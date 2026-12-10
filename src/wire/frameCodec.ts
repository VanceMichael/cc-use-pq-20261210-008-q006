import { compressLzRle, decompressLzRle } from '../protocol/bitstream';
import {
  authFailureCodeFromLookup,
  buildAuthTrailer, computeFrameHmac, constantTimeEqual, parseAuthTrailerAt,
  signRecordRegion,
} from '../auth/hmac';
import { OfflineKeyRing } from '../auth/keyring';
import { canonicalLogicalDigest, crc16Ccitt, crc32c, sha256Hex } from '../protocol/checksum';
import {
  AUTH_TAG_BYTES,
  CODE_TO_OPERATION, ContainerHeader, DecodeBudget, decodeStrictUtf8, DEFAULT_DECODE_BUDGET,
  FrameAuthReference, FrameTrustLevel, FRAME_FLAG_AUTHENTICATED, FRAME_FLAG_COMPRESSED,
  FRAME_FLAG_HAS_EXT, FRAME_KNOWN_BITS_MASK, FRAME_KNOWN_BITS_MASK_V3, FRAME_OP_MASK,
  OPERATION_TO_CODE, resolveDecodeBudget, ScalarTlvEntry, STBF_HEADER_BYTES, STBF_MAGIC_BYTES,
  STBF_MAGIC_U32, StubRecord, SupportedWireVersion, SVAR_HEADER_BYTES, SVAR_MAGIC_BYTES,
  SVAR_MAGIC_U32, TLV_WIRE_BYTES, TLV_WIRE_UINT32, TLV_WIRE_UTF8, V1_BITMAP_DISCOUNT_CENTS,
  V1_BITMAP_KNOWN_MASK, V1_BITMAP_NOTE_TEXT, V1_BITMAP_PERK_CODE, V1_BITMAP_SEALED_COUNT,
  V1_BITMAP_SEAT_ZONE, validateStubRecordDomain, WireCodecError, WireFrameEnvelope, WireFrameHeader,
} from '../protocol/constants';

export interface FrameAuthSigningOptions {
  readonly keyRing: OfflineKeyRing;
  readonly keySlotId: number;
  readonly authBatchId: number;
  readonly authSeq: number;
}

export interface FrameAuthContext {
  readonly keyRing: OfflineKeyRing;
  /** 强制认证：未签名帧将被拒绝（AUTH_STRICT_REQUIRED）。 */
  readonly requireAuthentication?: boolean;
}

export interface FrameEncodeOptions {
  readonly frameVersion?: SupportedWireVersion;
  readonly compress?: boolean;
  readonly budget?: Partial<DecodeBudget>;
  readonly auth?: FrameAuthSigningOptions;
}

export interface ArchiveEncodeOptions extends FrameEncodeOptions {
  readonly containerVersion?: 1 | 2;
  readonly flags?: number;
  readonly venueEpoch?: number;
  readonly createdAtSec?: number;
  readonly authBatchId?: number;
  readonly authStartSeq?: number;
  /** 逐帧认证序号；缺省使用 authStartSeq + 索引。 */
  readonly authSeqByIndex?: readonly number[];
}

export function encodeContainerHeader(options?: {
  readonly containerVersion?: 1 | 2;
  readonly flags?: number;
  readonly venueEpoch?: number;
  readonly createdAtSec?: number;
  readonly requiresAuthentication?: boolean;
}): Buffer {
  const header = Buffer.alloc(SVAR_HEADER_BYTES);
  SVAR_MAGIC_BYTES.copy(header, 0);
  header.writeUInt8(options?.containerVersion ?? 2, 4);
  const flags = (options?.flags ?? 0) & 0xff;
  header.writeUInt8((flags | (options?.requiresAuthentication ? 0x01 : 0)) & 0xff, 5);
  header.writeUInt16BE((options?.venueEpoch ?? 1) & 0xffff, 6);
  header.writeUInt32BE((options?.createdAtSec ?? 1_765_360_000) >>> 0, 8);
  header.writeUInt16BE(0, 12);
  header.writeUInt16BE(crc16Ccitt(header, 0, 14), 14);
  return header;
}

export function decodeContainerHeader(source: Uint8Array, byteOffset = 0): ContainerHeader {
  if (source.byteLength - byteOffset < SVAR_HEADER_BYTES) {
    throw new WireCodecError('CONTAINER_TRUNCATED', `容器头不足 ${SVAR_HEADER_BYTES} 字节`, byteOffset);
  }
  const view = Buffer.from(source.buffer, source.byteOffset + byteOffset, SVAR_HEADER_BYTES);
  if (view.readUInt32BE(0) !== SVAR_MAGIC_U32) {
    throw new WireCodecError('CONTAINER_BAD_MAGIC', '归档文件起始魔数不是 SVAR', byteOffset);
  }
  const rawVersion = view.readUInt8(4);
  if (rawVersion !== 1 && rawVersion !== 2) {
    throw new WireCodecError('CONTAINER_UNSUPPORTED_VERSION', `不支持的 SVAR 容器版本 ${rawVersion}`, byteOffset);
  }
  const flags = view.readUInt8(5);
  const venueEpoch = view.readUInt16BE(6);
  const createdAtSec = view.readUInt32BE(8);
  if (view.readUInt16BE(12) !== 0 || (flags & 0xfe) !== 0) {
    throw new WireCodecError('CONTAINER_HEADER_CRC_MISMATCH', '容器头保留字段包含未知标志位', byteOffset);
  }
  const expectedCrc = crc16Ccitt(view, 0, 14);
  const actualCrc = view.readUInt16BE(14);
  if (expectedCrc !== actualCrc) {
    throw new WireCodecError('CONTAINER_HEADER_CRC_MISMATCH', '容器头 CRC16 校验失败', byteOffset);
  }
  return {
    containerVersion: rawVersion,
    flags,
    venueEpoch,
    createdAtSec,
    headerCrc16: actualCrc,
    requiresAuthentication: (flags & 0x01) !== 0,
  };
}

function writeShortUtf8Field(target: Buffer[], text: string, maxBytes: number): void {
  const bytes = Buffer.from(text, 'utf8');
  if (bytes.byteLength > 255 || bytes.byteLength > maxBytes) {
    throw new WireCodecError('PAYLOAD_MALFORMED_FIELD', `短文本长度 ${bytes.byteLength} 超出单字节上限`);
  }
  target.push(Buffer.from([bytes.byteLength]), bytes);
}

function writeMediumUtf8Field(target: Buffer[], text: string, maxBytes: number): void {
  const bytes = Buffer.from(text, 'utf8');
  if (bytes.byteLength > 0xffff || bytes.byteLength > maxBytes) {
    throw new WireCodecError('PAYLOAD_MALFORMED_FIELD', `备注长度 ${bytes.byteLength} 超出预算 ${maxBytes}`);
  }
  const prefix = Buffer.alloc(2);
  prefix.writeUInt16BE(bytes.byteLength, 0);
  target.push(prefix, bytes);
}

function buildPresenceBitmap(record: StubRecord): number {
  let bitmap = 0;
  if (record.seatZone !== undefined) bitmap |= V1_BITMAP_SEAT_ZONE;
  if (record.perkCode !== undefined) bitmap |= V1_BITMAP_PERK_CODE;
  if (record.discountCents !== undefined) bitmap |= V1_BITMAP_DISCOUNT_CENTS;
  if (record.noteText !== undefined) bitmap |= V1_BITMAP_NOTE_TEXT;
  if (record.sealedCount !== undefined) bitmap |= V1_BITMAP_SEALED_COUNT;
  return bitmap;
}

function encodeScalarTlvSection(extensions: readonly ScalarTlvEntry[], budget: DecodeBudget): Buffer {
  if (extensions.length > budget.maxTlvCount) {
    throw new WireCodecError('PAYLOAD_TLV_COUNT_EXCEEDED', `TLV 条目数 ${extensions.length} 超出上限`);
  }
  const seenTags = new Set<number>();
  const parts: Buffer[] = [Buffer.from([extensions.length])];

  for (const item of extensions) {
    if (!Number.isInteger(item.tag) || item.tag < 1 || item.tag > 255) {
      throw new WireCodecError('PAYLOAD_MALFORMED_FIELD', `非法 TLV 标签号 ${item.tag}`);
    }
    if (seenTags.has(item.tag)) {
      throw new WireCodecError('PAYLOAD_TLV_DUPLICATE_TAG', `重复的同级 TLV 标签 0x${item.tag.toString(16)}`);
    }
    seenTags.add(item.tag);

    let wireType: number;
    let valueBytes: Buffer;
    if (item.data.kind === 'utf8') {
      wireType = TLV_WIRE_UTF8;
      valueBytes = Buffer.from(item.data.value, 'utf8');
      if (valueBytes.byteLength > budget.maxStringFieldBytes) {
        throw new WireCodecError('PAYLOAD_MALFORMED_FIELD', 'TLV 文本值超出长度预算');
      }
    } else if (item.data.kind === 'uint32') {
      wireType = TLV_WIRE_UINT32;
      if (!Number.isInteger(item.data.value) || item.data.value < 0 || item.data.value > 0xffffffff) {
        throw new WireCodecError('PAYLOAD_MALFORMED_FIELD', 'TLV uint32 数值越界');
      }
      valueBytes = Buffer.alloc(4);
      valueBytes.writeUInt32BE(item.data.value >>> 0, 0);
    } else {
      wireType = TLV_WIRE_BYTES;
      valueBytes = Buffer.from(item.data.value);
      if (valueBytes.byteLength > budget.maxStringFieldBytes) {
        throw new WireCodecError('PAYLOAD_MALFORMED_FIELD', 'TLV 字节数组超出长度预算');
      }
    }
    const itemHeader = Buffer.alloc(4);
    itemHeader.writeUInt8(item.tag, 0);
    itemHeader.writeUInt8(wireType, 1);
    itemHeader.writeUInt16BE(valueBytes.byteLength, 2);
    parts.push(itemHeader, valueBytes);
  }
  return Buffer.concat(parts);
}

function encodeInnerRecordPayload(record: StubRecord, version: SupportedWireVersion, budget: DecodeBudget): {
  readonly payload: Buffer;
  readonly hasExtensions: boolean;
} {
  validateStubRecordDomain(record, budget);
  const parts: Buffer[] = [];
  writeShortUtf8Field(parts, record.boothId, budget.maxStringFieldBytes);
  writeShortUtf8Field(parts, record.stubSerial, budget.maxStringFieldBytes);

  const fixedCore = Buffer.alloc(5);
  fixedCore.writeUInt32BE(record.eventTimestampSec >>> 0, 0);
  const bitmap = buildPresenceBitmap(record);
  fixedCore.writeUInt8(bitmap, 4);
  parts.push(fixedCore);

  if ((bitmap & V1_BITMAP_SEAT_ZONE) !== 0) writeShortUtf8Field(parts, record.seatZone!, budget.maxStringFieldBytes);
  if ((bitmap & V1_BITMAP_PERK_CODE) !== 0) writeShortUtf8Field(parts, record.perkCode!, budget.maxStringFieldBytes);
  if ((bitmap & V1_BITMAP_DISCOUNT_CENTS) !== 0) {
    const centsBuf = Buffer.alloc(4);
    centsBuf.writeUInt32BE(record.discountCents! >>> 0, 0);
    parts.push(centsBuf);
  }
  if ((bitmap & V1_BITMAP_NOTE_TEXT) !== 0) writeMediumUtf8Field(parts, record.noteText!, budget.maxStringFieldBytes);
  if ((bitmap & V1_BITMAP_SEALED_COUNT) !== 0) {
    const sealBuf = Buffer.alloc(4);
    sealBuf.writeUInt32BE(record.sealedCount! >>> 0, 0);
    parts.push(sealBuf);
  }

  if (version === 1 && record.extensions && record.extensions.length > 0) {
    throw new WireCodecError('FRAME_INVALID_FLAGS', 'STBF v1 帧不支持携带扩展 TLV 段');
  }
  const hasExtensions = version === 2 && Boolean(record.extensions && record.extensions.length > 0);
  if (hasExtensions) parts.push(encodeScalarTlvSection(record.extensions!, budget));
  return { payload: Buffer.concat(parts), hasExtensions };
}

export function validateHeaderBudget(header: WireFrameHeader, budget: DecodeBudget = DEFAULT_DECODE_BUDGET, byteOffset = 0): void {
  if (header.compressedLength > budget.maxFrameCompressedBytes) {
    throw new WireCodecError('BUDGET_COMPRESSED_SIZE_EXCEEDED', `声明压缩长度 ${header.compressedLength} 超出上限`, byteOffset);
  }
  if (header.uncompressedLength > budget.maxFrameUncompressedBytes) {
    throw new WireCodecError('BUDGET_UNCOMPRESSED_SIZE_EXCEEDED', `声明解压长度 ${header.uncompressedLength} 超出上限`, byteOffset);
  }
  if (!header.compressed && header.compressedLength !== header.uncompressedLength) {
    throw new WireCodecError('FRAME_INVALID_FLAGS', '未压缩帧的压缩长度与原始长度必须一致', byteOffset);
  }
  const maxAllowedByRatio = Math.max(budget.expansionGraceBytes, Math.max(1, header.compressedLength) * budget.maxExpansionRatio);
  if (header.uncompressedLength > maxAllowedByRatio) {
    throw new WireCodecError('BUDGET_EXPANSION_RATIO_EXCEEDED', '帧头声明膨胀比超出预算门禁', byteOffset);
  }
}

export function decodeFrameHeaderAt(source: Uint8Array, byteOffset: number, budget: DecodeBudget = DEFAULT_DECODE_BUDGET): WireFrameHeader {
  if (source.byteLength - byteOffset < STBF_HEADER_BYTES) {
    throw new WireCodecError('FRAME_TRUNCATED_HEADER', `剩余字节不足帧头长度 ${STBF_HEADER_BYTES}`, byteOffset);
  }
  const view = Buffer.from(source.buffer, source.byteOffset + byteOffset, STBF_HEADER_BYTES);
  if (view.readUInt32BE(0) !== STBF_MAGIC_U32) {
    throw new WireCodecError('FRAME_BAD_MAGIC', '帧同步魔数不是 STBF', byteOffset);
  }
  const expectedHeaderCrc = crc16Ccitt(view, 0, 22);
  const actualHeaderCrc = view.readUInt16BE(22);
  if (expectedHeaderCrc !== actualHeaderCrc) {
    throw new WireCodecError('FRAME_HEADER_CRC_MISMATCH', '帧头 CRC16 不匹配', byteOffset);
  }
  const rawVersion = view.readUInt8(4);
  if (rawVersion !== 1 && rawVersion !== 2 && rawVersion !== 3) {
    throw new WireCodecError('FRAME_UNSUPPORTED_VERSION', `不支持的 STBF 帧版本 ${rawVersion}`, byteOffset);
  }
  const opAndFlags = view.readUInt8(5);
  const knownBits = rawVersion === 3 ? FRAME_KNOWN_BITS_MASK_V3 : FRAME_KNOWN_BITS_MASK;
  if ((opAndFlags & ~knownBits) !== 0) {
    throw new WireCodecError('FRAME_INVALID_FLAGS', `帧头包含未知保留标志位 0x${opAndFlags.toString(16)}`, byteOffset);
  }
  const operation = CODE_TO_OPERATION[opAndFlags & FRAME_OP_MASK];
  if (!operation) {
    throw new WireCodecError('FRAME_INVALID_FLAGS', `未知业务操作码 ${opAndFlags & FRAME_OP_MASK}`, byteOffset);
  }
  const compressed = (opAndFlags & FRAME_FLAG_COMPRESSED) !== 0;
  const hasExtensions = (opAndFlags & FRAME_FLAG_HAS_EXT) !== 0;
  const authenticated = rawVersion === 3 && (opAndFlags & FRAME_FLAG_AUTHENTICATED) !== 0;
  if (rawVersion === 1 && hasExtensions) {
    throw new WireCodecError('FRAME_INVALID_FLAGS', 'STBF v1 帧禁止置位扩展 TLV 标志', byteOffset);
  }
  if (rawVersion !== 3 && (opAndFlags & FRAME_FLAG_AUTHENTICATED) !== 0) {
    throw new WireCodecError('FRAME_INVALID_FLAGS', 'STBF v1/v2 帧禁止置位认证标志', byteOffset);
  }

  const header: WireFrameHeader = {
    frameVersion: rawVersion === 3 ? 2 : rawVersion as 1 | 2,
    operation,
    compressed,
    hasExtensions,
    authenticated,
    recordSeq: view.readUInt32BE(6),
    compressedLength: view.readUInt32BE(10),
    uncompressedLength: view.readUInt32BE(14),
    payloadCrc32c: view.readUInt32BE(18),
    headerCrc16: actualHeaderCrc,
  };
  validateHeaderBudget(header, budget, byteOffset);
  return header;
}

function decodeScalarTlvSection(payload: Uint8Array, cursorStart: number, baseByteOffset: number, budget: DecodeBudget): {
  readonly entries: ScalarTlvEntry[];
  readonly nextCursor: number;
} {
  if (cursorStart >= payload.byteLength) {
    throw new WireCodecError('PAYLOAD_TLV_TRUNCATED', '已置位扩展标志但缺少 TLV 计数头', baseByteOffset + cursorStart);
  }
  const count = payload[cursorStart]!;
  if (count === 0 || count > budget.maxTlvCount) {
    throw new WireCodecError('PAYLOAD_TLV_COUNT_EXCEEDED', `非法 TLV 条目计数 ${count}`, baseByteOffset + cursorStart);
  }
  let cursor = cursorStart + 1;
  const seenTags = new Set<number>();
  const entries: ScalarTlvEntry[] = [];
  const view = Buffer.from(payload.buffer, payload.byteOffset, payload.byteLength);

  for (let idx = 0; idx < count; idx += 1) {
    if (cursor + 4 > payload.byteLength) {
      throw new WireCodecError('PAYLOAD_TLV_TRUNCATED', 'TLV 头部在帧边界前截断', baseByteOffset + cursor);
    }
    const tag = view.readUInt8(cursor);
    const wireType = view.readUInt8(cursor + 1);
    const valueLen = view.readUInt16BE(cursor + 2);
    const itemOffset = baseByteOffset + cursor;
    cursor += 4;

    if (tag === 0) throw new WireCodecError('PAYLOAD_MALFORMED_FIELD', 'TLV 标签不得为 0', itemOffset);
    if (seenTags.has(tag)) throw new WireCodecError('PAYLOAD_TLV_DUPLICATE_TAG', `重复 TLV 标签 0x${tag.toString(16)}`, itemOffset);
    seenTags.add(tag);

    if (cursor + valueLen > payload.byteLength) {
      throw new WireCodecError('PAYLOAD_TLV_TRUNCATED', `TLV 声明长度 ${valueLen} 越出帧尾边界`, itemOffset);
    }
    const slice = payload.subarray(cursor, cursor + valueLen);
    cursor += valueLen;

    if (wireType === TLV_WIRE_UTF8) {
      entries.push({ tag, data: { kind: 'utf8', value: decodeStrictUtf8(slice, itemOffset, budget.maxStringFieldBytes) } });
    } else if (wireType === TLV_WIRE_UINT32) {
      if (valueLen !== 4) throw new WireCodecError('PAYLOAD_MALFORMED_FIELD', 'uint32 TLV 长度必须为 4', itemOffset);
      entries.push({ tag, data: { kind: 'uint32', value: Buffer.from(slice.buffer, slice.byteOffset, 4).readUInt32BE(0) } });
    } else if (wireType === TLV_WIRE_BYTES) {
      if (valueLen > budget.maxStringFieldBytes) throw new WireCodecError('PAYLOAD_MALFORMED_FIELD', '二进制 TLV 超出单字段预算', itemOffset);
      entries.push({ tag, data: { kind: 'bytes', value: Uint8Array.from(slice) } });
    } else {
      throw new WireCodecError('PAYLOAD_MALFORMED_FIELD', `未知 TLV 标量编码类型 ${wireType}`, itemOffset);
    }
  }
  return { entries, nextCursor: cursor };
}

function decodeInnerRecordPayload(payload: Uint8Array, header: WireFrameHeader, baseByteOffset: number, budget: DecodeBudget): StubRecord {
  const view = Buffer.from(payload.buffer, payload.byteOffset, payload.byteLength);
  let cursor = 0;
  const readShortString = (): string => {
    if (cursor + 1 > payload.byteLength) throw new WireCodecError('PAYLOAD_MALFORMED_FIELD', '短文本长度字节截断', baseByteOffset + cursor);
    const len = view.readUInt8(cursor++);
    if (cursor + len > payload.byteLength) throw new WireCodecError('PAYLOAD_MALFORMED_FIELD', '短文本越出载荷边界', baseByteOffset + cursor);
    const text = decodeStrictUtf8(payload.subarray(cursor, cursor + len), baseByteOffset + cursor, budget.maxStringFieldBytes);
    cursor += len;
    return text;
  };

  const boothId = readShortString();
  const stubSerial = readShortString();
  if (cursor + 5 > payload.byteLength) throw new WireCodecError('PAYLOAD_MALFORMED_FIELD', '固定核心字段截断', baseByteOffset + cursor);
  const eventTimestampSec = view.readUInt32BE(cursor);
  const bitmap = view.readUInt8(cursor + 4);
  cursor += 5;

  if ((bitmap & ~V1_BITMAP_KNOWN_MASK) !== 0) {
    throw new WireCodecError('PAYLOAD_MALFORMED_FIELD', `未知字段位图标志 0x${bitmap.toString(16)}`, baseByteOffset + cursor - 1);
  }
  let seatZone: string | undefined;
  let perkCode: string | undefined;
  let discountCents: number | undefined;
  let noteText: string | undefined;
  let sealedCount: number | undefined;

  if ((bitmap & V1_BITMAP_SEAT_ZONE) !== 0) seatZone = readShortString();
  if ((bitmap & V1_BITMAP_PERK_CODE) !== 0) perkCode = readShortString();
  if ((bitmap & V1_BITMAP_DISCOUNT_CENTS) !== 0) {
    if (cursor + 4 > payload.byteLength) throw new WireCodecError('PAYLOAD_MALFORMED_FIELD', '优惠金额字段截断', baseByteOffset + cursor);
    discountCents = view.readUInt32BE(cursor);
    cursor += 4;
  }
  if ((bitmap & V1_BITMAP_NOTE_TEXT) !== 0) {
    if (cursor + 2 > payload.byteLength) throw new WireCodecError('PAYLOAD_MALFORMED_FIELD', '备注长度前缀截断', baseByteOffset + cursor);
    const noteLen = view.readUInt16BE(cursor);
    cursor += 2;
    if (cursor + noteLen > payload.byteLength) throw new WireCodecError('PAYLOAD_MALFORMED_FIELD', '备注文本截断', baseByteOffset + cursor);
    noteText = decodeStrictUtf8(payload.subarray(cursor, cursor + noteLen), baseByteOffset + cursor, budget.maxStringFieldBytes);
    cursor += noteLen;
  }
  if ((bitmap & V1_BITMAP_SEALED_COUNT) !== 0) {
    if (cursor + 4 > payload.byteLength) throw new WireCodecError('PAYLOAD_MALFORMED_FIELD', '封口计数字段截断', baseByteOffset + cursor);
    sealedCount = view.readUInt32BE(cursor);
    cursor += 4;
  }

  let extensions: ScalarTlvEntry[] | undefined;
  if (header.hasExtensions) {
    const parsedTlv = decodeScalarTlvSection(payload, cursor, baseByteOffset, budget);
    extensions = parsedTlv.entries;
    cursor = parsedTlv.nextCursor;
  }
  if (cursor !== payload.byteLength) {
    throw new WireCodecError('PAYLOAD_MALFORMED_FIELD', `载荷残留 ${payload.byteLength - cursor} 字节未消费脏数据`, baseByteOffset + cursor);
  }

  const record: StubRecord = {
    boothId,
    recordSeq: header.recordSeq,
    operation: header.operation,
    stubSerial,
    eventTimestampSec,
    ...(seatZone !== undefined ? { seatZone } : {}),
    ...(perkCode !== undefined ? { perkCode } : {}),
    ...(discountCents !== undefined ? { discountCents } : {}),
    ...(noteText !== undefined ? { noteText } : {}),
    ...(sealedCount !== undefined ? { sealedCount } : {}),
    ...(extensions !== undefined ? { extensions } : {}),
  };
  validateStubRecordDomain(record, budget, baseByteOffset);
  return record;
}

export function encodeRecordFrame(record: StubRecord, options?: FrameEncodeOptions): Buffer {
  const budget = resolveDecodeBudget(options?.budget);
  const auth = options?.auth;
  const requestedVersion: SupportedWireVersion = options?.frameVersion ?? 2;
  if (requestedVersion === 3 && !auth) {
    throw new WireCodecError('AUTH_STRICT_REQUIRED', 'STBF v3 认证帧必须提供密钥槽签名参数');
  }
  if (auth && requestedVersion === 1) {
    throw new WireCodecError('FRAME_INVALID_FLAGS', 'STBF v1 帧不支持 HMAC 认证');
  }
  const wireVersion: SupportedWireVersion = auth ? 3 : requestedVersion;
  const frameVersion: 1 | 2 = wireVersion === 1 ? 1 : 2;
  const shouldCompress = options?.compress ?? frameVersion === 2;
  const { payload: plainPayload, hasExtensions } = encodeInnerRecordPayload(record, frameVersion, budget);
  if (plainPayload.byteLength > budget.maxFrameUncompressedBytes) {
    throw new WireCodecError('BUDGET_UNCOMPRESSED_SIZE_EXCEEDED', `记录长度 ${plainPayload.byteLength} 超出单帧上限`);
  }
  const bodyBytes = shouldCompress ? compressLzRle(plainPayload, budget) : plainPayload;
  if (bodyBytes.byteLength > budget.maxFrameCompressedBytes) {
    throw new WireCodecError('BUDGET_COMPRESSED_SIZE_EXCEEDED', `帧体长度 ${bodyBytes.byteLength} 超出压缩帧上限`);
  }

  let opAndFlags = OPERATION_TO_CODE[record.operation] & FRAME_OP_MASK;
  if (shouldCompress) opAndFlags |= FRAME_FLAG_COMPRESSED;
  if (hasExtensions) opAndFlags |= FRAME_FLAG_HAS_EXT;
  if (auth) opAndFlags |= FRAME_FLAG_AUTHENTICATED;

  const header = Buffer.alloc(STBF_HEADER_BYTES);
  STBF_MAGIC_BYTES.copy(header, 0);
  header.writeUInt8(wireVersion, 4);
  header.writeUInt8(opAndFlags, 5);
  header.writeUInt32BE(record.recordSeq >>> 0, 6);
  header.writeUInt32BE(bodyBytes.byteLength >>> 0, 10);
  header.writeUInt32BE(plainPayload.byteLength >>> 0, 14);
  header.writeUInt32BE(crc32c(bodyBytes) >>> 0, 18);
  header.writeUInt16BE(crc16Ccitt(header, 0, 22), 22);

  if (!auth) return Buffer.concat([header, bodyBytes]);

  const slot = auth.keyRing.getSlot(auth.keySlotId);
  if (!slot) {
    throw new WireCodecError('AUTH_UNKNOWN_KEY_SLOT', `签名密钥槽 ${auth.keySlotId} 不存在`);
  }
  auth.keyRing.requireSigningSlotForBooth(auth.keySlotId, record.boothId, auth.authSeq);
  if (!Number.isInteger(auth.authBatchId) || auth.authBatchId < 0 || auth.authBatchId > 0xffffffff) {
    throw new WireCodecError('AUTH_TRAILER_MALFORMED', `非法认证批次号 ${auth.authBatchId}`);
  }
  if (slot.boothId !== record.boothId) {
    throw new WireCodecError('AUTH_KEY_BOOTH_SCOPE_MISMATCH', `密钥槽 ${slot.slotId} 不属于服务台 ${record.boothId}`);
  }
  const trailerInput = {
    boothId: record.boothId,
    keySlotId: slot.slotId,
    keyGeneration: slot.keyGeneration,
    authBatchId: auth.authBatchId,
    authSeq: auth.authSeq,
  };
  // 标签覆盖帧头+帧体+尾段元数据；先以占位零标签构造成本，再对完整元数据区签名。
  const placeholderTag = Buffer.alloc(AUTH_TAG_BYTES);
  const draftTrailer = buildAuthTrailer(trailerInput, placeholderTag);
  const signedRegion = Buffer.concat([header, bodyBytes, draftTrailer.subarray(0, draftTrailer.byteLength - AUTH_TAG_BYTES)]);
  const tag = signRecordRegion(slot.secret, signedRegion, trailerInput);
  const finalTrailer = buildAuthTrailer(trailerInput, tag);
  return Buffer.concat([header, bodyBytes, finalTrailer]);
}

interface DecodedFrameParts {
  readonly header: WireFrameHeader;
  readonly bodyStart: number;
  readonly bodyEnd: number;
  readonly frameEnd: number;
  readonly plainPayload: Uint8Array;
  readonly record: StubRecord;
  readonly authReference: FrameAuthReference | null;
  readonly authTag: Uint8Array | null;
}

/**
 * 尾段结束位置是否落在“流结尾或下一帧同步魔数”上。
 * 仅凭长度自描述无法区分“标签被物理截断后吃到下一帧字节”与“合法结构但旧标签”，
 * 因此用边界对齐作为物理截断的判定信号；不对下一帧头做预算解析，
 * 以免把后续帧头炸弹误判为截断。
 */
function isAuthTrailerBoundaryHint(source: Uint8Array, offset: number): boolean {
  if (offset === source.byteLength) return true;
  if (source.byteLength - offset < 4) return false;
  return source[offset] === 0x53 && source[offset + 1] === 0x54
    && source[offset + 2] === 0x42 && source[offset + 3] === 0x46;
}

function decodeFrameParts(
  source: Uint8Array,
  byteOffset: number,
  budget: DecodeBudget,
): DecodedFrameParts {
  const header = decodeFrameHeaderAt(source, byteOffset, budget);
  const bodyStart = byteOffset + STBF_HEADER_BYTES;
  const bodyEnd = bodyStart + header.compressedLength;
  if (bodyEnd > source.byteLength) {
    throw new WireCodecError('FRAME_TRUNCATED_BODY', `帧体结束位置 ${bodyEnd} 超出流长度 ${source.byteLength}`, byteOffset);
  }
  // 在解析任何认证元数据之前，先以帧头声明的严格上限完成 CRC 与解压预算校验，
  // 避免伪造超长帧头诱导越界读取或提前耗费大块哈希算力。
  if (!Number.isInteger(header.compressedLength) || header.compressedLength < 0) {
    throw new WireCodecError('FRAME_INVALID_FLAGS', '帧体声明长度非法', byteOffset);
  }
  const bodySlice = source.subarray(bodyStart, bodyEnd);
  if (crc32c(bodySlice) !== header.payloadCrc32c) {
    throw new WireCodecError('FRAME_PAYLOAD_CRC_MISMATCH', '载荷 CRC32C 校验失败', bodyStart);
  }

  const plainPayload = header.compressed ? decompressLzRle(bodySlice, budget, bodyStart) : bodySlice;
  if (plainPayload.byteLength !== header.uncompressedLength) {
    throw new WireCodecError('BITSTREAM_LENGTH_MISMATCH', `解压长度 ${plainPayload.byteLength} 与声明 ${header.uncompressedLength} 不符`, bodyStart);
  }
  // 先解出业务记录，再解析认证尾段：即使尾段损坏也能凭记录归属到具体服务台，
  // 从而完成故障域隔离；同时帧头声明的长度上限此前已全部通过预算门禁。
  const record = decodeInnerRecordPayload(plainPayload, header, bodyStart, budget);

  let authReference: FrameAuthReference | null = null;
  let authTag: Uint8Array | null = null;
  let frameEnd = bodyEnd;
  if (header.authenticated) {
    if (header.frameVersion === 1) {
      throw new WireCodecError('FRAME_INVALID_FLAGS', 'STBF v1 帧不允许携带认证尾段', bodyEnd);
    }
    const parsed = parseAuthTrailerAt(source, bodyEnd, source.byteLength, budget.maxAuthTrailerBytes);
    authReference = parsed.reference;
    authTag = parsed.tag;
    frameEnd = parsed.reference.trailerEndOffset;
    // 尾段之后必须紧邻文件结尾或下一个合法 STBF 帧头；否则说明本帧在尾段处被物理截断，
    // 而不是“结构合法但标签不符”的蓄意伪造，必须留给有界前瞻重同步处理。
    if (!isAuthTrailerBoundaryHint(source, frameEnd)) {
      throw new WireCodecError('AUTH_TRAILER_MALFORMED', '认证尾段之后未对齐到下一个合法帧边界，判定为物理截断', bodyEnd);
    }
  }
  return { header, bodyStart, bodyEnd, frameEnd, plainPayload, record, authReference, authTag };
}

export interface FrameAuthVerdict {
  readonly authState: FrameTrustLevel;
  readonly failureCode?: import('../protocol/constants').DecodeErrorCode;
  readonly failureMessage?: string;
}

/**
 * 对已解析帧执行 HMAC 验签与密钥环合规校验。返回值区分：
 *   UNSIGNED、HARDWARE_HMAC_VERIFIED、RETIRED_KEY_HMAC_VERIFIED、UNTRUSTED（附失败码）。
 * 任何签名/密钥/序号违规都以 UNTRUSTED 返回，由调用方决定是否升级为篡改封锁。
 */
export function verifyFrameParts(
  source: Uint8Array,
  parts: Pick<DecodedFrameParts, 'header' | 'record' | 'authReference' | 'authTag'>,
  authContext: FrameAuthContext | undefined,
  frameStartOffset: number,
): FrameAuthVerdict {
  const { header, record, authReference, authTag } = parts;
  if (!header.authenticated) {
    if (authContext?.requireAuthentication) {
      return { authState: 'UNTRUSTED', failureCode: 'AUTH_STRICT_REQUIRED', failureMessage: '强制认证策略下禁止收录未签名帧' };
    }
    return { authState: 'UNSIGNED_V1_ACCEPTED' };
  }
  if (!authContext) {
    return { authState: 'UNTRUSTED', failureCode: 'AUTH_POLICY_REJECTED', failureMessage: '认证帧缺少密钥环上下文，无法验签' };
  }
  if (!authReference || !authTag) {
    return { authState: 'UNTRUSTED', failureCode: 'AUTH_TRAILER_MISSING', failureMessage: '认证标志置位但缺少尾段' };
  }
  if (record.boothId !== authReference.boothId) {
    return {
      authState: 'UNTRUSTED',
      failureCode: 'AUTH_KEY_BOOTH_SCOPE_MISMATCH',
      failureMessage: `认证尾段服务台 ${authReference.boothId} 与业务记录 ${record.boothId} 不一致`,
    };
  }
  const lookup = authContext.keyRing.resolveForVerification(
    authReference.keySlotId, authReference.boothId, authReference.keyGeneration, authReference.authSeq,
  );
  if (!lookup.resolution) {
    return {
      authState: 'UNTRUSTED',
      failureCode: authFailureCodeFromLookup(lookup.failure ?? 'UNKNOWN_SLOT'),
      failureMessage: `密钥槽解析失败: ${lookup.failure}`,
    };
  }
  const slot = lookup.resolution.slot;
  const signedEnd = authReference.trailerEndOffset - AUTH_TAG_BYTES;
  const signedRegion = source.subarray(frameStartOffset, signedEnd);
  const expectedTag = computeFrameHmac(slot.secret, signedRegion, {
    boothId: authReference.boothId,
    keySlotId: authReference.keySlotId,
    keyGeneration: authReference.keyGeneration,
  });
  if (!constantTimeEqual(expectedTag, authTag)) {
    return {
      authState: 'UNTRUSTED',
      failureCode: 'AUTH_TAG_MISMATCH',
      failureMessage: `帧 HMAC-SHA256 验签失败 (slot=${authReference.keySlotId}, gen=${authReference.keyGeneration}, seq=${authReference.authSeq})`,
    };
  }
  return { authState: lookup.resolution.status === 'RETIRED' ? 'RETIRED_KEY_HMAC_VERIFIED' : 'HARDWARE_HMAC_VERIFIED' };
}

function buildVerifiedEnvelope(
  source: Uint8Array,
  parts: DecodedFrameParts,
  verdict: { readonly authState: FrameTrustLevel },
  byteOffset: number,
  frameIndex: number,
): WireFrameEnvelope {
  const authState = verdict.authState === 'HARDWARE_HMAC_VERIFIED' ? 'AUTHENTICATED'
    : verdict.authState === 'RETIRED_KEY_HMAC_VERIFIED' ? 'AUTHENTICATED_RETIRED_KEY'
      : 'UNSIGNED';
  return {
    frameIndex,
    startOffset: byteOffset,
    endOffset: parts.frameEnd,
    frameVersion: parts.header.frameVersion,
    wasCompressed: parts.header.compressed,
    headerCrc16: parts.header.headerCrc16,
    payloadCrc32c: parts.header.payloadCrc32c,
    rawSha256: sha256Hex(source, byteOffset, parts.frameEnd),
    logicalDigest: canonicalLogicalDigest(parts.record),
    record: parts.record,
    authState,
    authReference: parts.authReference,
    trustLevel: verdict.authState,
  };
}

export function decodeRecordFrameAt(
  source: Uint8Array,
  byteOffset: number,
  frameIndex = 0,
  budgetOverrides?: Partial<DecodeBudget>,
  authContext?: FrameAuthContext,
): WireFrameEnvelope {
  const budget = resolveDecodeBudget(budgetOverrides);
  const parts = decodeFrameParts(source, byteOffset, budget);
  const verdict = verifyFrameParts(source, parts, authContext, byteOffset);
  if (verdict.failureCode) {
    throw new WireCodecError(verdict.failureCode, verdict.failureMessage ?? '帧认证失败', byteOffset);
  }
  return buildVerifiedEnvelope(source, parts, verdict, byteOffset, frameIndex);
}

/**
 * 解码帧并在验签失败时返回判定而不抛出，供扫描器区分物理坏帧与蓄意伪造。
 */
export function inspectRecordFrameAt(
  source: Uint8Array,
  byteOffset: number,
  frameIndex: number,
  budget: DecodeBudget,
  authContext?: FrameAuthContext,
): { readonly envelope: WireFrameEnvelope | null; readonly verdict: FrameAuthVerdict } {
  const parts = decodeFrameParts(source, byteOffset, budget);
  const verdict = verifyFrameParts(source, parts, authContext, byteOffset);
  const isVerified = verdict.authState === 'HARDWARE_HMAC_VERIFIED'
    || verdict.authState === 'RETIRED_KEY_HMAC_VERIFIED'
    || verdict.authState === 'UNSIGNED_V1_ACCEPTED';
  if (!isVerified) return { envelope: null, verdict };
  return { envelope: buildVerifiedEnvelope(source, parts, verdict, byteOffset, frameIndex), verdict };
}

/**
 * 解析并验签单帧，失败时同时返回可用于篡改诊断的部分信息（服务台归属、尾段引用）。
 * 该函数不会因认证失败抛出，仅在结构性/预算性错误时抛出 WireCodecError。
 */
export function inspectRecordFrameDetailed(
  source: Uint8Array,
  byteOffset: number,
  frameIndex: number,
  budget: DecodeBudget,
  authContext?: FrameAuthContext,
): {
  readonly envelope: WireFrameEnvelope | null;
  readonly verdict: FrameAuthVerdict;
  readonly partialRecord: StubRecord | null;
  readonly authReference: FrameAuthReference | null;
  readonly frameEnd: number | null;
} {
  const parts = decodeFrameParts(source, byteOffset, budget);
  const verdict = verifyFrameParts(source, parts, authContext, byteOffset);
  const isVerified = verdict.authState === 'HARDWARE_HMAC_VERIFIED'
    || verdict.authState === 'RETIRED_KEY_HMAC_VERIFIED'
    || verdict.authState === 'UNSIGNED_V1_ACCEPTED';
  return {
    envelope: isVerified ? buildVerifiedEnvelope(source, parts, verdict, byteOffset, frameIndex) : null,
    verdict,
    partialRecord: parts.record,
    authReference: parts.authReference,
    frameEnd: parts.frameEnd,
  };
}

export type { DecodedFrameParts };

export function encodeArchive(records: readonly StubRecord[], options?: ArchiveEncodeOptions): Buffer {
  const budget = resolveDecodeBudget(options?.budget);
  if (records.length > budget.maxFramesPerArchive) {
    throw new WireCodecError('FRAME_COUNT_EXCEEDED', `归档帧数量 ${records.length} 超出上限`);
  }
  const frameVersion = options?.frameVersion ?? options?.containerVersion ?? 2;
  const containerHeader = encodeContainerHeader({
    containerVersion: options?.containerVersion === 1 ? 1 : (options?.containerVersion ?? (frameVersion === 1 ? 1 : 2)),
    flags: options?.flags,
    venueEpoch: options?.venueEpoch,
    createdAtSec: options?.createdAtSec,
    requiresAuthentication: Boolean(options?.auth) || Boolean(options?.flags && (options.flags & 0x01) !== 0),
  });
  const chunks: Buffer[] = [containerHeader];
  let totalBytes = containerHeader.byteLength;
  const baseBatchId = options?.authBatchId ?? 1;
  const baseAuthSeq = options?.authStartSeq ?? 1;
  records.forEach((record, idx) => {
    const encodedFrame = encodeRecordFrame(record, {
      frameVersion,
      compress: options?.compress,
      budget,
      ...(options?.auth ? {
        auth: { ...options.auth, authBatchId: baseBatchId, authSeq: options.authSeqByIndex?.[idx] ?? (baseAuthSeq + idx) },
      } : {}),
    });
    totalBytes += encodedFrame.byteLength;
    if (totalBytes > budget.maxArchiveBytes) {
      throw new WireCodecError('ARCHIVE_SIZE_EXCEEDED', `归档大小 ${totalBytes} 超出预算上限`);
    }
    chunks.push(encodedFrame);
  });
  return Buffer.concat(chunks);
}
