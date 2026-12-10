"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.encodeContainerHeader = encodeContainerHeader;
exports.decodeContainerHeader = decodeContainerHeader;
exports.validateHeaderBudget = validateHeaderBudget;
exports.decodeFrameHeaderAt = decodeFrameHeaderAt;
exports.encodeRecordFrame = encodeRecordFrame;
exports.verifyFrameParts = verifyFrameParts;
exports.decodeRecordFrameAt = decodeRecordFrameAt;
exports.inspectRecordFrameAt = inspectRecordFrameAt;
exports.inspectRecordFrameDetailed = inspectRecordFrameDetailed;
exports.encodeArchive = encodeArchive;
const bitstream_1 = require("../protocol/bitstream");
const hmac_1 = require("../auth/hmac");
const checksum_1 = require("../protocol/checksum");
const constants_1 = require("../protocol/constants");
function encodeContainerHeader(options) {
    const header = Buffer.alloc(constants_1.SVAR_HEADER_BYTES);
    constants_1.SVAR_MAGIC_BYTES.copy(header, 0);
    header.writeUInt8(options?.containerVersion ?? 2, 4);
    const flags = (options?.flags ?? 0) & 0xff;
    header.writeUInt8((flags | (options?.requiresAuthentication ? 0x01 : 0)) & 0xff, 5);
    header.writeUInt16BE((options?.venueEpoch ?? 1) & 0xffff, 6);
    header.writeUInt32BE((options?.createdAtSec ?? 1_765_360_000) >>> 0, 8);
    header.writeUInt16BE(0, 12);
    header.writeUInt16BE((0, checksum_1.crc16Ccitt)(header, 0, 14), 14);
    return header;
}
function decodeContainerHeader(source, byteOffset = 0) {
    if (source.byteLength - byteOffset < constants_1.SVAR_HEADER_BYTES) {
        throw new constants_1.WireCodecError('CONTAINER_TRUNCATED', `容器头不足 ${constants_1.SVAR_HEADER_BYTES} 字节`, byteOffset);
    }
    const view = Buffer.from(source.buffer, source.byteOffset + byteOffset, constants_1.SVAR_HEADER_BYTES);
    if (view.readUInt32BE(0) !== constants_1.SVAR_MAGIC_U32) {
        throw new constants_1.WireCodecError('CONTAINER_BAD_MAGIC', '归档文件起始魔数不是 SVAR', byteOffset);
    }
    const rawVersion = view.readUInt8(4);
    if (rawVersion !== 1 && rawVersion !== 2) {
        throw new constants_1.WireCodecError('CONTAINER_UNSUPPORTED_VERSION', `不支持的 SVAR 容器版本 ${rawVersion}`, byteOffset);
    }
    const flags = view.readUInt8(5);
    const venueEpoch = view.readUInt16BE(6);
    const createdAtSec = view.readUInt32BE(8);
    if (view.readUInt16BE(12) !== 0 || (flags & 0xfe) !== 0) {
        throw new constants_1.WireCodecError('CONTAINER_HEADER_CRC_MISMATCH', '容器头保留字段包含未知标志位', byteOffset);
    }
    const expectedCrc = (0, checksum_1.crc16Ccitt)(view, 0, 14);
    const actualCrc = view.readUInt16BE(14);
    if (expectedCrc !== actualCrc) {
        throw new constants_1.WireCodecError('CONTAINER_HEADER_CRC_MISMATCH', '容器头 CRC16 校验失败', byteOffset);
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
function writeShortUtf8Field(target, text, maxBytes) {
    const bytes = Buffer.from(text, 'utf8');
    if (bytes.byteLength > 255 || bytes.byteLength > maxBytes) {
        throw new constants_1.WireCodecError('PAYLOAD_MALFORMED_FIELD', `短文本长度 ${bytes.byteLength} 超出单字节上限`);
    }
    target.push(Buffer.from([bytes.byteLength]), bytes);
}
function writeMediumUtf8Field(target, text, maxBytes) {
    const bytes = Buffer.from(text, 'utf8');
    if (bytes.byteLength > 0xffff || bytes.byteLength > maxBytes) {
        throw new constants_1.WireCodecError('PAYLOAD_MALFORMED_FIELD', `备注长度 ${bytes.byteLength} 超出预算 ${maxBytes}`);
    }
    const prefix = Buffer.alloc(2);
    prefix.writeUInt16BE(bytes.byteLength, 0);
    target.push(prefix, bytes);
}
function buildPresenceBitmap(record) {
    let bitmap = 0;
    if (record.seatZone !== undefined)
        bitmap |= constants_1.V1_BITMAP_SEAT_ZONE;
    if (record.perkCode !== undefined)
        bitmap |= constants_1.V1_BITMAP_PERK_CODE;
    if (record.discountCents !== undefined)
        bitmap |= constants_1.V1_BITMAP_DISCOUNT_CENTS;
    if (record.noteText !== undefined)
        bitmap |= constants_1.V1_BITMAP_NOTE_TEXT;
    if (record.sealedCount !== undefined)
        bitmap |= constants_1.V1_BITMAP_SEALED_COUNT;
    return bitmap;
}
function encodeScalarTlvSection(extensions, budget) {
    if (extensions.length > budget.maxTlvCount) {
        throw new constants_1.WireCodecError('PAYLOAD_TLV_COUNT_EXCEEDED', `TLV 条目数 ${extensions.length} 超出上限`);
    }
    const seenTags = new Set();
    const parts = [Buffer.from([extensions.length])];
    for (const item of extensions) {
        if (!Number.isInteger(item.tag) || item.tag < 1 || item.tag > 255) {
            throw new constants_1.WireCodecError('PAYLOAD_MALFORMED_FIELD', `非法 TLV 标签号 ${item.tag}`);
        }
        if (seenTags.has(item.tag)) {
            throw new constants_1.WireCodecError('PAYLOAD_TLV_DUPLICATE_TAG', `重复的同级 TLV 标签 0x${item.tag.toString(16)}`);
        }
        seenTags.add(item.tag);
        let wireType;
        let valueBytes;
        if (item.data.kind === 'utf8') {
            wireType = constants_1.TLV_WIRE_UTF8;
            valueBytes = Buffer.from(item.data.value, 'utf8');
            if (valueBytes.byteLength > budget.maxStringFieldBytes) {
                throw new constants_1.WireCodecError('PAYLOAD_MALFORMED_FIELD', 'TLV 文本值超出长度预算');
            }
        }
        else if (item.data.kind === 'uint32') {
            wireType = constants_1.TLV_WIRE_UINT32;
            if (!Number.isInteger(item.data.value) || item.data.value < 0 || item.data.value > 0xffffffff) {
                throw new constants_1.WireCodecError('PAYLOAD_MALFORMED_FIELD', 'TLV uint32 数值越界');
            }
            valueBytes = Buffer.alloc(4);
            valueBytes.writeUInt32BE(item.data.value >>> 0, 0);
        }
        else {
            wireType = constants_1.TLV_WIRE_BYTES;
            valueBytes = Buffer.from(item.data.value);
            if (valueBytes.byteLength > budget.maxStringFieldBytes) {
                throw new constants_1.WireCodecError('PAYLOAD_MALFORMED_FIELD', 'TLV 字节数组超出长度预算');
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
function encodeInnerRecordPayload(record, version, budget) {
    (0, constants_1.validateStubRecordDomain)(record, budget);
    const parts = [];
    writeShortUtf8Field(parts, record.boothId, budget.maxStringFieldBytes);
    writeShortUtf8Field(parts, record.stubSerial, budget.maxStringFieldBytes);
    const fixedCore = Buffer.alloc(5);
    fixedCore.writeUInt32BE(record.eventTimestampSec >>> 0, 0);
    const bitmap = buildPresenceBitmap(record);
    fixedCore.writeUInt8(bitmap, 4);
    parts.push(fixedCore);
    if ((bitmap & constants_1.V1_BITMAP_SEAT_ZONE) !== 0)
        writeShortUtf8Field(parts, record.seatZone, budget.maxStringFieldBytes);
    if ((bitmap & constants_1.V1_BITMAP_PERK_CODE) !== 0)
        writeShortUtf8Field(parts, record.perkCode, budget.maxStringFieldBytes);
    if ((bitmap & constants_1.V1_BITMAP_DISCOUNT_CENTS) !== 0) {
        const centsBuf = Buffer.alloc(4);
        centsBuf.writeUInt32BE(record.discountCents >>> 0, 0);
        parts.push(centsBuf);
    }
    if ((bitmap & constants_1.V1_BITMAP_NOTE_TEXT) !== 0)
        writeMediumUtf8Field(parts, record.noteText, budget.maxStringFieldBytes);
    if ((bitmap & constants_1.V1_BITMAP_SEALED_COUNT) !== 0) {
        const sealBuf = Buffer.alloc(4);
        sealBuf.writeUInt32BE(record.sealedCount >>> 0, 0);
        parts.push(sealBuf);
    }
    if (version === 1 && record.extensions && record.extensions.length > 0) {
        throw new constants_1.WireCodecError('FRAME_INVALID_FLAGS', 'STBF v1 帧不支持携带扩展 TLV 段');
    }
    const hasExtensions = version === 2 && Boolean(record.extensions && record.extensions.length > 0);
    if (hasExtensions)
        parts.push(encodeScalarTlvSection(record.extensions, budget));
    return { payload: Buffer.concat(parts), hasExtensions };
}
function validateHeaderBudget(header, budget = constants_1.DEFAULT_DECODE_BUDGET, byteOffset = 0) {
    if (header.compressedLength > budget.maxFrameCompressedBytes) {
        throw new constants_1.WireCodecError('BUDGET_COMPRESSED_SIZE_EXCEEDED', `声明压缩长度 ${header.compressedLength} 超出上限`, byteOffset);
    }
    if (header.uncompressedLength > budget.maxFrameUncompressedBytes) {
        throw new constants_1.WireCodecError('BUDGET_UNCOMPRESSED_SIZE_EXCEEDED', `声明解压长度 ${header.uncompressedLength} 超出上限`, byteOffset);
    }
    if (!header.compressed && header.compressedLength !== header.uncompressedLength) {
        throw new constants_1.WireCodecError('FRAME_INVALID_FLAGS', '未压缩帧的压缩长度与原始长度必须一致', byteOffset);
    }
    const maxAllowedByRatio = Math.max(budget.expansionGraceBytes, Math.max(1, header.compressedLength) * budget.maxExpansionRatio);
    if (header.uncompressedLength > maxAllowedByRatio) {
        throw new constants_1.WireCodecError('BUDGET_EXPANSION_RATIO_EXCEEDED', '帧头声明膨胀比超出预算门禁', byteOffset);
    }
}
function decodeFrameHeaderAt(source, byteOffset, budget = constants_1.DEFAULT_DECODE_BUDGET) {
    if (source.byteLength - byteOffset < constants_1.STBF_HEADER_BYTES) {
        throw new constants_1.WireCodecError('FRAME_TRUNCATED_HEADER', `剩余字节不足帧头长度 ${constants_1.STBF_HEADER_BYTES}`, byteOffset);
    }
    const view = Buffer.from(source.buffer, source.byteOffset + byteOffset, constants_1.STBF_HEADER_BYTES);
    if (view.readUInt32BE(0) !== constants_1.STBF_MAGIC_U32) {
        throw new constants_1.WireCodecError('FRAME_BAD_MAGIC', '帧同步魔数不是 STBF', byteOffset);
    }
    const expectedHeaderCrc = (0, checksum_1.crc16Ccitt)(view, 0, 22);
    const actualHeaderCrc = view.readUInt16BE(22);
    if (expectedHeaderCrc !== actualHeaderCrc) {
        throw new constants_1.WireCodecError('FRAME_HEADER_CRC_MISMATCH', '帧头 CRC16 不匹配', byteOffset);
    }
    const rawVersion = view.readUInt8(4);
    if (rawVersion !== 1 && rawVersion !== 2 && rawVersion !== 3) {
        throw new constants_1.WireCodecError('FRAME_UNSUPPORTED_VERSION', `不支持的 STBF 帧版本 ${rawVersion}`, byteOffset);
    }
    const opAndFlags = view.readUInt8(5);
    const knownBits = rawVersion === 3 ? constants_1.FRAME_KNOWN_BITS_MASK_V3 : constants_1.FRAME_KNOWN_BITS_MASK;
    if ((opAndFlags & ~knownBits) !== 0) {
        throw new constants_1.WireCodecError('FRAME_INVALID_FLAGS', `帧头包含未知保留标志位 0x${opAndFlags.toString(16)}`, byteOffset);
    }
    const operation = constants_1.CODE_TO_OPERATION[opAndFlags & constants_1.FRAME_OP_MASK];
    if (!operation) {
        throw new constants_1.WireCodecError('FRAME_INVALID_FLAGS', `未知业务操作码 ${opAndFlags & constants_1.FRAME_OP_MASK}`, byteOffset);
    }
    const compressed = (opAndFlags & constants_1.FRAME_FLAG_COMPRESSED) !== 0;
    const hasExtensions = (opAndFlags & constants_1.FRAME_FLAG_HAS_EXT) !== 0;
    const authenticated = rawVersion === 3 && (opAndFlags & constants_1.FRAME_FLAG_AUTHENTICATED) !== 0;
    if (rawVersion === 1 && hasExtensions) {
        throw new constants_1.WireCodecError('FRAME_INVALID_FLAGS', 'STBF v1 帧禁止置位扩展 TLV 标志', byteOffset);
    }
    if (rawVersion !== 3 && (opAndFlags & constants_1.FRAME_FLAG_AUTHENTICATED) !== 0) {
        throw new constants_1.WireCodecError('FRAME_INVALID_FLAGS', 'STBF v1/v2 帧禁止置位认证标志', byteOffset);
    }
    const header = {
        frameVersion: rawVersion === 3 ? 2 : rawVersion,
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
function decodeScalarTlvSection(payload, cursorStart, baseByteOffset, budget) {
    if (cursorStart >= payload.byteLength) {
        throw new constants_1.WireCodecError('PAYLOAD_TLV_TRUNCATED', '已置位扩展标志但缺少 TLV 计数头', baseByteOffset + cursorStart);
    }
    const count = payload[cursorStart];
    if (count === 0 || count > budget.maxTlvCount) {
        throw new constants_1.WireCodecError('PAYLOAD_TLV_COUNT_EXCEEDED', `非法 TLV 条目计数 ${count}`, baseByteOffset + cursorStart);
    }
    let cursor = cursorStart + 1;
    const seenTags = new Set();
    const entries = [];
    const view = Buffer.from(payload.buffer, payload.byteOffset, payload.byteLength);
    for (let idx = 0; idx < count; idx += 1) {
        if (cursor + 4 > payload.byteLength) {
            throw new constants_1.WireCodecError('PAYLOAD_TLV_TRUNCATED', 'TLV 头部在帧边界前截断', baseByteOffset + cursor);
        }
        const tag = view.readUInt8(cursor);
        const wireType = view.readUInt8(cursor + 1);
        const valueLen = view.readUInt16BE(cursor + 2);
        const itemOffset = baseByteOffset + cursor;
        cursor += 4;
        if (tag === 0)
            throw new constants_1.WireCodecError('PAYLOAD_MALFORMED_FIELD', 'TLV 标签不得为 0', itemOffset);
        if (seenTags.has(tag))
            throw new constants_1.WireCodecError('PAYLOAD_TLV_DUPLICATE_TAG', `重复 TLV 标签 0x${tag.toString(16)}`, itemOffset);
        seenTags.add(tag);
        if (cursor + valueLen > payload.byteLength) {
            throw new constants_1.WireCodecError('PAYLOAD_TLV_TRUNCATED', `TLV 声明长度 ${valueLen} 越出帧尾边界`, itemOffset);
        }
        const slice = payload.subarray(cursor, cursor + valueLen);
        cursor += valueLen;
        if (wireType === constants_1.TLV_WIRE_UTF8) {
            entries.push({ tag, data: { kind: 'utf8', value: (0, constants_1.decodeStrictUtf8)(slice, itemOffset, budget.maxStringFieldBytes) } });
        }
        else if (wireType === constants_1.TLV_WIRE_UINT32) {
            if (valueLen !== 4)
                throw new constants_1.WireCodecError('PAYLOAD_MALFORMED_FIELD', 'uint32 TLV 长度必须为 4', itemOffset);
            entries.push({ tag, data: { kind: 'uint32', value: Buffer.from(slice.buffer, slice.byteOffset, 4).readUInt32BE(0) } });
        }
        else if (wireType === constants_1.TLV_WIRE_BYTES) {
            if (valueLen > budget.maxStringFieldBytes)
                throw new constants_1.WireCodecError('PAYLOAD_MALFORMED_FIELD', '二进制 TLV 超出单字段预算', itemOffset);
            entries.push({ tag, data: { kind: 'bytes', value: Uint8Array.from(slice) } });
        }
        else {
            throw new constants_1.WireCodecError('PAYLOAD_MALFORMED_FIELD', `未知 TLV 标量编码类型 ${wireType}`, itemOffset);
        }
    }
    return { entries, nextCursor: cursor };
}
function decodeInnerRecordPayload(payload, header, baseByteOffset, budget) {
    const view = Buffer.from(payload.buffer, payload.byteOffset, payload.byteLength);
    let cursor = 0;
    const readShortString = () => {
        if (cursor + 1 > payload.byteLength)
            throw new constants_1.WireCodecError('PAYLOAD_MALFORMED_FIELD', '短文本长度字节截断', baseByteOffset + cursor);
        const len = view.readUInt8(cursor++);
        if (cursor + len > payload.byteLength)
            throw new constants_1.WireCodecError('PAYLOAD_MALFORMED_FIELD', '短文本越出载荷边界', baseByteOffset + cursor);
        const text = (0, constants_1.decodeStrictUtf8)(payload.subarray(cursor, cursor + len), baseByteOffset + cursor, budget.maxStringFieldBytes);
        cursor += len;
        return text;
    };
    const boothId = readShortString();
    const stubSerial = readShortString();
    if (cursor + 5 > payload.byteLength)
        throw new constants_1.WireCodecError('PAYLOAD_MALFORMED_FIELD', '固定核心字段截断', baseByteOffset + cursor);
    const eventTimestampSec = view.readUInt32BE(cursor);
    const bitmap = view.readUInt8(cursor + 4);
    cursor += 5;
    if ((bitmap & ~constants_1.V1_BITMAP_KNOWN_MASK) !== 0) {
        throw new constants_1.WireCodecError('PAYLOAD_MALFORMED_FIELD', `未知字段位图标志 0x${bitmap.toString(16)}`, baseByteOffset + cursor - 1);
    }
    let seatZone;
    let perkCode;
    let discountCents;
    let noteText;
    let sealedCount;
    if ((bitmap & constants_1.V1_BITMAP_SEAT_ZONE) !== 0)
        seatZone = readShortString();
    if ((bitmap & constants_1.V1_BITMAP_PERK_CODE) !== 0)
        perkCode = readShortString();
    if ((bitmap & constants_1.V1_BITMAP_DISCOUNT_CENTS) !== 0) {
        if (cursor + 4 > payload.byteLength)
            throw new constants_1.WireCodecError('PAYLOAD_MALFORMED_FIELD', '优惠金额字段截断', baseByteOffset + cursor);
        discountCents = view.readUInt32BE(cursor);
        cursor += 4;
    }
    if ((bitmap & constants_1.V1_BITMAP_NOTE_TEXT) !== 0) {
        if (cursor + 2 > payload.byteLength)
            throw new constants_1.WireCodecError('PAYLOAD_MALFORMED_FIELD', '备注长度前缀截断', baseByteOffset + cursor);
        const noteLen = view.readUInt16BE(cursor);
        cursor += 2;
        if (cursor + noteLen > payload.byteLength)
            throw new constants_1.WireCodecError('PAYLOAD_MALFORMED_FIELD', '备注文本截断', baseByteOffset + cursor);
        noteText = (0, constants_1.decodeStrictUtf8)(payload.subarray(cursor, cursor + noteLen), baseByteOffset + cursor, budget.maxStringFieldBytes);
        cursor += noteLen;
    }
    if ((bitmap & constants_1.V1_BITMAP_SEALED_COUNT) !== 0) {
        if (cursor + 4 > payload.byteLength)
            throw new constants_1.WireCodecError('PAYLOAD_MALFORMED_FIELD', '封口计数字段截断', baseByteOffset + cursor);
        sealedCount = view.readUInt32BE(cursor);
        cursor += 4;
    }
    let extensions;
    if (header.hasExtensions) {
        const parsedTlv = decodeScalarTlvSection(payload, cursor, baseByteOffset, budget);
        extensions = parsedTlv.entries;
        cursor = parsedTlv.nextCursor;
    }
    if (cursor !== payload.byteLength) {
        throw new constants_1.WireCodecError('PAYLOAD_MALFORMED_FIELD', `载荷残留 ${payload.byteLength - cursor} 字节未消费脏数据`, baseByteOffset + cursor);
    }
    const record = {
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
    (0, constants_1.validateStubRecordDomain)(record, budget, baseByteOffset);
    return record;
}
function encodeRecordFrame(record, options) {
    const budget = (0, constants_1.resolveDecodeBudget)(options?.budget);
    const auth = options?.auth;
    const requestedVersion = options?.frameVersion ?? 2;
    if (requestedVersion === 3 && !auth) {
        throw new constants_1.WireCodecError('AUTH_STRICT_REQUIRED', 'STBF v3 认证帧必须提供密钥槽签名参数');
    }
    if (auth && requestedVersion === 1) {
        throw new constants_1.WireCodecError('FRAME_INVALID_FLAGS', 'STBF v1 帧不支持 HMAC 认证');
    }
    const wireVersion = auth ? 3 : requestedVersion;
    const frameVersion = wireVersion === 1 ? 1 : 2;
    const shouldCompress = options?.compress ?? frameVersion === 2;
    const { payload: plainPayload, hasExtensions } = encodeInnerRecordPayload(record, frameVersion, budget);
    if (plainPayload.byteLength > budget.maxFrameUncompressedBytes) {
        throw new constants_1.WireCodecError('BUDGET_UNCOMPRESSED_SIZE_EXCEEDED', `记录长度 ${plainPayload.byteLength} 超出单帧上限`);
    }
    const bodyBytes = shouldCompress ? (0, bitstream_1.compressLzRle)(plainPayload, budget) : plainPayload;
    if (bodyBytes.byteLength > budget.maxFrameCompressedBytes) {
        throw new constants_1.WireCodecError('BUDGET_COMPRESSED_SIZE_EXCEEDED', `帧体长度 ${bodyBytes.byteLength} 超出压缩帧上限`);
    }
    let opAndFlags = constants_1.OPERATION_TO_CODE[record.operation] & constants_1.FRAME_OP_MASK;
    if (shouldCompress)
        opAndFlags |= constants_1.FRAME_FLAG_COMPRESSED;
    if (hasExtensions)
        opAndFlags |= constants_1.FRAME_FLAG_HAS_EXT;
    if (auth)
        opAndFlags |= constants_1.FRAME_FLAG_AUTHENTICATED;
    const header = Buffer.alloc(constants_1.STBF_HEADER_BYTES);
    constants_1.STBF_MAGIC_BYTES.copy(header, 0);
    header.writeUInt8(wireVersion, 4);
    header.writeUInt8(opAndFlags, 5);
    header.writeUInt32BE(record.recordSeq >>> 0, 6);
    header.writeUInt32BE(bodyBytes.byteLength >>> 0, 10);
    header.writeUInt32BE(plainPayload.byteLength >>> 0, 14);
    header.writeUInt32BE((0, checksum_1.crc32c)(bodyBytes) >>> 0, 18);
    header.writeUInt16BE((0, checksum_1.crc16Ccitt)(header, 0, 22), 22);
    if (!auth)
        return Buffer.concat([header, bodyBytes]);
    const slot = auth.keyRing.getSlot(auth.keySlotId);
    if (!slot) {
        throw new constants_1.WireCodecError('AUTH_UNKNOWN_KEY_SLOT', `签名密钥槽 ${auth.keySlotId} 不存在`);
    }
    auth.keyRing.requireSigningSlotForBooth(auth.keySlotId, record.boothId, auth.authSeq);
    if (!Number.isInteger(auth.authBatchId) || auth.authBatchId < 0 || auth.authBatchId > 0xffffffff) {
        throw new constants_1.WireCodecError('AUTH_TRAILER_MALFORMED', `非法认证批次号 ${auth.authBatchId}`);
    }
    if (slot.boothId !== record.boothId) {
        throw new constants_1.WireCodecError('AUTH_KEY_BOOTH_SCOPE_MISMATCH', `密钥槽 ${slot.slotId} 不属于服务台 ${record.boothId}`);
    }
    const trailerInput = {
        boothId: record.boothId,
        keySlotId: slot.slotId,
        keyGeneration: slot.keyGeneration,
        authBatchId: auth.authBatchId,
        authSeq: auth.authSeq,
    };
    // 标签覆盖帧头+帧体+尾段元数据；先以占位零标签构造成本，再对完整元数据区签名。
    const placeholderTag = Buffer.alloc(constants_1.AUTH_TAG_BYTES);
    const draftTrailer = (0, hmac_1.buildAuthTrailer)(trailerInput, placeholderTag);
    const signedRegion = Buffer.concat([header, bodyBytes, draftTrailer.subarray(0, draftTrailer.byteLength - constants_1.AUTH_TAG_BYTES)]);
    const tag = (0, hmac_1.signRecordRegion)(slot.secret, signedRegion, trailerInput);
    const finalTrailer = (0, hmac_1.buildAuthTrailer)(trailerInput, tag);
    return Buffer.concat([header, bodyBytes, finalTrailer]);
}
/**
 * 尾段结束位置是否落在“流结尾或下一帧同步魔数”上。
 * 仅凭长度自描述无法区分“标签被物理截断后吃到下一帧字节”与“合法结构但旧标签”，
 * 因此用边界对齐作为物理截断的判定信号；不对下一帧头做预算解析，
 * 以免把后续帧头炸弹误判为截断。
 */
function isAuthTrailerBoundaryHint(source, offset) {
    if (offset === source.byteLength)
        return true;
    if (source.byteLength - offset < 4)
        return false;
    return source[offset] === 0x53 && source[offset + 1] === 0x54
        && source[offset + 2] === 0x42 && source[offset + 3] === 0x46;
}
function decodeFrameParts(source, byteOffset, budget) {
    const header = decodeFrameHeaderAt(source, byteOffset, budget);
    const bodyStart = byteOffset + constants_1.STBF_HEADER_BYTES;
    const bodyEnd = bodyStart + header.compressedLength;
    if (bodyEnd > source.byteLength) {
        throw new constants_1.WireCodecError('FRAME_TRUNCATED_BODY', `帧体结束位置 ${bodyEnd} 超出流长度 ${source.byteLength}`, byteOffset);
    }
    // 在解析任何认证元数据之前，先以帧头声明的严格上限完成 CRC 与解压预算校验，
    // 避免伪造超长帧头诱导越界读取或提前耗费大块哈希算力。
    if (!Number.isInteger(header.compressedLength) || header.compressedLength < 0) {
        throw new constants_1.WireCodecError('FRAME_INVALID_FLAGS', '帧体声明长度非法', byteOffset);
    }
    const bodySlice = source.subarray(bodyStart, bodyEnd);
    if ((0, checksum_1.crc32c)(bodySlice) !== header.payloadCrc32c) {
        throw new constants_1.WireCodecError('FRAME_PAYLOAD_CRC_MISMATCH', '载荷 CRC32C 校验失败', bodyStart);
    }
    const plainPayload = header.compressed ? (0, bitstream_1.decompressLzRle)(bodySlice, budget, bodyStart) : bodySlice;
    if (plainPayload.byteLength !== header.uncompressedLength) {
        throw new constants_1.WireCodecError('BITSTREAM_LENGTH_MISMATCH', `解压长度 ${plainPayload.byteLength} 与声明 ${header.uncompressedLength} 不符`, bodyStart);
    }
    // 先解出业务记录，再解析认证尾段：即使尾段损坏也能凭记录归属到具体服务台，
    // 从而完成故障域隔离；同时帧头声明的长度上限此前已全部通过预算门禁。
    const record = decodeInnerRecordPayload(plainPayload, header, bodyStart, budget);
    let authReference = null;
    let authTag = null;
    let frameEnd = bodyEnd;
    if (header.authenticated) {
        if (header.frameVersion === 1) {
            throw new constants_1.WireCodecError('FRAME_INVALID_FLAGS', 'STBF v1 帧不允许携带认证尾段', bodyEnd);
        }
        const parsed = (0, hmac_1.parseAuthTrailerAt)(source, bodyEnd, source.byteLength, budget.maxAuthTrailerBytes);
        authReference = parsed.reference;
        authTag = parsed.tag;
        frameEnd = parsed.reference.trailerEndOffset;
        // 尾段之后必须紧邻文件结尾或下一个合法 STBF 帧头；否则说明本帧在尾段处被物理截断，
        // 而不是“结构合法但标签不符”的蓄意伪造，必须留给有界前瞻重同步处理。
        if (!isAuthTrailerBoundaryHint(source, frameEnd)) {
            throw new constants_1.WireCodecError('AUTH_TRAILER_MALFORMED', '认证尾段之后未对齐到下一个合法帧边界，判定为物理截断', bodyEnd);
        }
    }
    return { header, bodyStart, bodyEnd, frameEnd, plainPayload, record, authReference, authTag };
}
/**
 * 对已解析帧执行 HMAC 验签与密钥环合规校验。返回值区分：
 *   UNSIGNED、HARDWARE_HMAC_VERIFIED、RETIRED_KEY_HMAC_VERIFIED、UNTRUSTED（附失败码）。
 * 任何签名/密钥/序号违规都以 UNTRUSTED 返回，由调用方决定是否升级为篡改封锁。
 */
function verifyFrameParts(source, parts, authContext, frameStartOffset) {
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
    const lookup = authContext.keyRing.resolveForVerification(authReference.keySlotId, authReference.boothId, authReference.keyGeneration, authReference.authSeq);
    if (!lookup.resolution) {
        return {
            authState: 'UNTRUSTED',
            failureCode: (0, hmac_1.authFailureCodeFromLookup)(lookup.failure ?? 'UNKNOWN_SLOT'),
            failureMessage: `密钥槽解析失败: ${lookup.failure}`,
        };
    }
    const slot = lookup.resolution.slot;
    const signedEnd = authReference.trailerEndOffset - constants_1.AUTH_TAG_BYTES;
    const signedRegion = source.subarray(frameStartOffset, signedEnd);
    const expectedTag = (0, hmac_1.computeFrameHmac)(slot.secret, signedRegion, {
        boothId: authReference.boothId,
        keySlotId: authReference.keySlotId,
        keyGeneration: authReference.keyGeneration,
    });
    if (!(0, hmac_1.constantTimeEqual)(expectedTag, authTag)) {
        return {
            authState: 'UNTRUSTED',
            failureCode: 'AUTH_TAG_MISMATCH',
            failureMessage: `帧 HMAC-SHA256 验签失败 (slot=${authReference.keySlotId}, gen=${authReference.keyGeneration}, seq=${authReference.authSeq})`,
        };
    }
    return { authState: lookup.resolution.status === 'RETIRED' ? 'RETIRED_KEY_HMAC_VERIFIED' : 'HARDWARE_HMAC_VERIFIED' };
}
function buildVerifiedEnvelope(source, parts, verdict, byteOffset, frameIndex) {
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
        rawSha256: (0, checksum_1.sha256Hex)(source, byteOffset, parts.frameEnd),
        logicalDigest: (0, checksum_1.canonicalLogicalDigest)(parts.record),
        record: parts.record,
        authState,
        authReference: parts.authReference,
        trustLevel: verdict.authState,
    };
}
function decodeRecordFrameAt(source, byteOffset, frameIndex = 0, budgetOverrides, authContext) {
    const budget = (0, constants_1.resolveDecodeBudget)(budgetOverrides);
    const parts = decodeFrameParts(source, byteOffset, budget);
    const verdict = verifyFrameParts(source, parts, authContext, byteOffset);
    if (verdict.failureCode) {
        throw new constants_1.WireCodecError(verdict.failureCode, verdict.failureMessage ?? '帧认证失败', byteOffset);
    }
    return buildVerifiedEnvelope(source, parts, verdict, byteOffset, frameIndex);
}
/**
 * 解码帧并在验签失败时返回判定而不抛出，供扫描器区分物理坏帧与蓄意伪造。
 */
function inspectRecordFrameAt(source, byteOffset, frameIndex, budget, authContext) {
    const parts = decodeFrameParts(source, byteOffset, budget);
    const verdict = verifyFrameParts(source, parts, authContext, byteOffset);
    const isVerified = verdict.authState === 'HARDWARE_HMAC_VERIFIED'
        || verdict.authState === 'RETIRED_KEY_HMAC_VERIFIED'
        || verdict.authState === 'UNSIGNED_V1_ACCEPTED';
    if (!isVerified)
        return { envelope: null, verdict };
    return { envelope: buildVerifiedEnvelope(source, parts, verdict, byteOffset, frameIndex), verdict };
}
/**
 * 解析并验签单帧，失败时同时返回可用于篡改诊断的部分信息（服务台归属、尾段引用）。
 * 该函数不会因认证失败抛出，仅在结构性/预算性错误时抛出 WireCodecError。
 */
function inspectRecordFrameDetailed(source, byteOffset, frameIndex, budget, authContext) {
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
function encodeArchive(records, options) {
    const budget = (0, constants_1.resolveDecodeBudget)(options?.budget);
    if (records.length > budget.maxFramesPerArchive) {
        throw new constants_1.WireCodecError('FRAME_COUNT_EXCEEDED', `归档帧数量 ${records.length} 超出上限`);
    }
    const frameVersion = options?.frameVersion ?? options?.containerVersion ?? 2;
    const containerHeader = encodeContainerHeader({
        containerVersion: options?.containerVersion === 1 ? 1 : (options?.containerVersion ?? (frameVersion === 1 ? 1 : 2)),
        flags: options?.flags,
        venueEpoch: options?.venueEpoch,
        createdAtSec: options?.createdAtSec,
        requiresAuthentication: Boolean(options?.auth) || Boolean(options?.flags && (options.flags & 0x01) !== 0),
    });
    const chunks = [containerHeader];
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
            throw new constants_1.WireCodecError('ARCHIVE_SIZE_EXCEEDED', `归档大小 ${totalBytes} 超出预算上限`);
        }
        chunks.push(encodedFrame);
    });
    return Buffer.concat(chunks);
}
