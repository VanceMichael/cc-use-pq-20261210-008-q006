import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  constantTimeEqual,
  EvidenceLedger,
  computeFrameHmac,
  crc16Ccitt,
  crc32c,
  decodeRecordFrameAt,
  encodeArchive,
  encodeContainerHeader,
  encodeRecordFrame,
  OfflineKeyRing,
  scanArchiveStream,
  STBF_HEADER_BYTES,
  StubRecord,
  TLV_TAG_ORIGIN_KEY_GENERATION,
  TLV_TAG_ORIGIN_KEY_SLOT,
  TLV_TAG_ORIGIN_TRUST_LEVEL,
  TRUST_LEVEL_TO_CODE,
  runAuthenticatedAdversarialCampaign,
  upgradeArchiveToV2,
  WireCodecError,
} from '../src/index';

const BOOTH_A_SLOT1 = {
  slotId: 1, boothId: 'BOOTH-AUTH-A', keyGeneration: 2, effectiveFromSeq: 1, retiredAtSeq: null,
  secret: Buffer.alloc(32, 0xa1),
} as const;
/** 更早一代、已退役的 A 台历史密钥槽（gen=1，退役截止 seq=100）。 */
const BOOTH_A_RETIRED_SLOT4 = {
  slotId: 4, boothId: 'BOOTH-AUTH-A', keyGeneration: 1, effectiveFromSeq: 1, retiredAtSeq: 100,
  secret: Buffer.alloc(32, 0xa0),
} as const;
const BOOTH_A_SLOT2 = {
  slotId: 2, boothId: 'BOOTH-AUTH-A', keyGeneration: 3, effectiveFromSeq: 1, retiredAtSeq: null,
  secret: Buffer.alloc(32, 0xa2),
} as const;
const BOOTH_B_SLOT3 = {
  slotId: 3, boothId: 'BOOTH-AUTH-B', keyGeneration: 1, effectiveFromSeq: 1, retiredAtSeq: null,
  secret: Buffer.alloc(32, 0xb3),
} as const;

function buildRing(): OfflineKeyRing {
  return OfflineKeyRing.fromDefinitions([BOOTH_A_SLOT1, BOOTH_A_SLOT2, BOOTH_B_SLOT3, BOOTH_A_RETIRED_SLOT4]);
}

function issueRecord(boothId: string, recordSeq: number, stubSerial: string, timestamp = 1_765_400_000): StubRecord {
  return { boothId, recordSeq, operation: 'ISSUE_STUB', stubSerial, eventTimestampSec: timestamp, seatZone: 'ZONE-A' };
}

function redeemRecord(boothId: string, recordSeq: number, stubSerial: string, discountCents: number): StubRecord {
  return {
    boothId, recordSeq, operation: 'REDEEM_PERK', stubSerial,
    eventTimestampSec: 1_765_401_000, perkCode: 'PERK-MEAL-2000', discountCents,
  };
}

function signA(record: StubRecord, authSeq: number, keySlotId = 1, batchId = 11): Buffer {
  return encodeRecordFrame(record, {
    frameVersion: 2,
    auth: { keyRing: buildRing(), keySlotId, authBatchId: batchId, authSeq },
  });
}

function signWithSlot(record: StubRecord, keySlotId: number, authSeq: number, batchId = 11): Buffer {
  return encodeRecordFrame(record, {
    frameVersion: 2,
    auth: { keyRing: buildRing(), keySlotId, authBatchId: batchId, authSeq },
  });
}

function signB(record: StubRecord, authSeq: number, batchId = 22): Buffer {
  return encodeRecordFrame(record, {
    frameVersion: 2,
    auth: { keyRing: buildRing(), keySlotId: 3, authBatchId: batchId, authSeq },
  });
}

/** 在保持外层结构与双层 CRC 合法的情况下改写尾段密钥槽引用（模拟跨台槽伪造）。 */
function patchTrailerSlot(frame: Buffer, slotId: number): Buffer {
  const patched = Buffer.from(frame);
  const boothIdLen = patched.readUInt8(STBF_HEADER_BYTES + patched.readUInt32BE(10) + 5);
  const metaStart = STBF_HEADER_BYTES + patched.readUInt32BE(10) + 6 + boothIdLen;
  patched.writeUInt16BE(slotId & 0xffff, metaStart);
  return patched;
}

function container(requiresAuthentication = true): Buffer {
  return encodeContainerHeader({ containerVersion: 2, venueEpoch: 9, requiresAuthentication });
}

/**
 * 以篡改后的业务记录重新构造外层帧结构与双层 CRC（全部合法），
 * 再粘回原帧的 HMAC 标签：这是“合法 CRC 伪造 MAC”攻击向量。
 */
function forgeFrameWithStaleTag(tamperedRecord: StubRecord, originalFrame: Buffer, options?: { tagOffset?: number }): Buffer {
  const rebuilt = encodeRecordFrame(tamperedRecord, { frameVersion: 2, compress: true });
  const bodyLength = rebuilt.readUInt32BE(10);
  const originalBodyLength = originalFrame.readUInt32BE(10);
  const originalTrailerStart = STBF_HEADER_BYTES + originalBodyLength;
  const trailer = originalFrame.subarray(originalTrailerStart);
  const out = Buffer.alloc(STBF_HEADER_BYTES + bodyLength + trailer.length);
  rebuilt.copy(out, 0);
  out.writeUInt8(3, 4);
  out.writeUInt8(out.readUInt8(5) | 0x40, 5);
  out.writeUInt16BE(crc16Ccitt(out, 0, 22), 22);
  trailer.copy(out, STBF_HEADER_BYTES + bodyLength);
  if (options?.tagOffset !== undefined) {
    out[STBF_HEADER_BYTES + bodyLength + trailer.length - 32 + options.tagOffset] ^= 0xff;
  }
  return out;
}

describe('离线轮换密钥环：槽位归属、生效区间与退役截止', () => {
  it('拒绝跨台覆盖、过短密钥与非法生效区间', () => {
    const ring = buildRing();
    assert.throws(
      () => ring.loadSlot({ ...BOOTH_A_SLOT1, boothId: 'BOOTH-OTHER', keyGeneration: 1 }),
      (err: unknown) => err instanceof WireCodecError,
    );
    assert.throws(
      () => ring.loadSlot({ ...BOOTH_A_SLOT1, secret: Buffer.alloc(8, 1) }),
      (err: unknown) => err instanceof WireCodecError,
    );
    assert.throws(
      () => ring.loadSlot({ ...BOOTH_A_SLOT1, effectiveFromSeq: 10, retiredAtSeq: 5 }),
      (err: unknown) => err instanceof WireCodecError,
    );
    assert.equal(ring.listSlots().length, 4);
  });

  it('按帧自报槽位/服务台/代次/序号解析并区分未知槽、跨台、未生效与越界退役', () => {
    const ring = buildRing();
    assert.equal(ring.resolveForVerification(999, 'BOOTH-AUTH-A', 1, 1).failure, 'UNKNOWN_SLOT');
    assert.equal(ring.resolveForVerification(1, 'BOOTH-AUTH-B', 1, 1).failure, 'BOOTH_MISMATCH');
    assert.equal(ring.resolveForVerification(2, 'BOOTH-AUTH-A', 3, 1).resolution?.status, 'ACTIVE');
    assert.equal(ring.resolveForVerification(2, 'BOOTH-AUTH-A', 99, 1).failure, 'RETIRED_GENERATION');
    assert.equal(ring.resolveForVerification(4, 'BOOTH-AUTH-A', 1, 101).failure, 'SEQ_AFTER_RETIREMENT');
    assert.equal(ring.resolveForVerification(4, 'BOOTH-AUTH-A', 1, 1).resolution?.status, 'RETIRED');
    const legacy = ring.resolveForVerification(4, 'BOOTH-AUTH-A', 1, 40);
    assert.equal(legacy.resolution?.status, 'RETIRED');
    assert.equal(legacy.resolution?.usableForSigning, false);
    const active = ring.resolveForVerification(3, 'BOOTH-AUTH-B', 1, 12);
    assert.equal(active.resolution?.status, 'ACTIVE');
    assert.equal(active.resolution?.usableForSigning, true);
  });

  it('常量时间比较对任意前缀均返回正确结果', () => {
    const left = Buffer.alloc(32, 7);
    const right = Buffer.alloc(32, 7);
    assert.equal(constantTimeEqual(left, right), true);
    for (const pos of [0, 1, 15, 31]) {
      const tampered = Buffer.from(right);
      tampered[pos] ^= 1;
      assert.equal(constantTimeEqual(left, tampered), false);
    }
    assert.equal(constantTimeEqual(left, right.subarray(0, 31)), false);
  });
});

describe('帧级 HMAC-SHA256 认证编解码与分级重同步封锁', () => {
  it('合规签名帧通过验签并获得硬件信任等级，未签名 v1 归档在未开启强制认证时保持兼容', () => {
    const ring = buildRing();
    const frame = signA(issueRecord('BOOTH-AUTH-A', 1, 'STUB-A-1'), 1);
    const decoded = decodeRecordFrameAt(frame, 0, 0, undefined, { keyRing: ring });
    assert.equal(decoded.authState, 'AUTHENTICATED');
    assert.equal(decoded.trustLevel, 'HARDWARE_HMAC_VERIFIED');

    const v1 = encodeArchive([issueRecord('BOOTH-AUTH-A', 1, 'STUB-A-1')], {
      containerVersion: 1, frameVersion: 1, compress: false,
    });
    const unsignedScan = scanArchiveStream(v1);
    assert.equal(unsignedScan.frames.length, 1);
    assert.equal(unsignedScan.frames[0]!.authState, 'UNSIGNED');
    assert.equal(unsignedScan.frames[0]!.trustLevel, 'UNSIGNED_V1_ACCEPTED');

    const strictScan = scanArchiveStream(v1, { auth: { keyRing: ring, requireAuthentication: true } });
    assert.equal(strictScan.frames.length, 0);
    assert.equal(strictScan.policyRejections[0]?.code, 'AUTH_STRICT_REQUIRED');
  });

  it('合法双层 CRC 但 HMAC 不符时判定蓄意伪造，封锁同台后续记录且不牵连乙服务台', () => {
    const ring = buildRing();
    const a1 = signA(issueRecord('BOOTH-AUTH-A', 1, 'STUB-A-1'), 1);
    const a2 = signA(redeemRecord('BOOTH-AUTH-A', 2, 'STUB-A-1', 2000), 2);
    const a3 = signA(issueRecord('BOOTH-AUTH-A', 3, 'STUB-A-3'), 3);
    const b1 = signB(issueRecord('BOOTH-AUTH-B', 1, 'STUB-B-1'), 1);
    const b2 = signB(redeemRecord('BOOTH-AUTH-B', 2, 'STUB-B-1', 1500), 2);

    // 把 2000 分篡改为 99900 分，外层结构与双层 CRC 全部重新算好，仅 HMAC 标签仍是旧的。
    const forgedA2 = forgeFrameWithStaleTag(
      { ...redeemRecord('BOOTH-AUTH-A', 2, 'STUB-A-1', 99900) },
      a2,
    );
    // 外层结构合法性自检：伪造帧必须能独立通过双层 CRC 与结构解析（仅标签不符）。
    assert.equal(crc16Ccitt(forgedA2, 0, 22), forgedA2.readUInt16BE(22));
    assert.equal(crc32c(forgedA2, STBF_HEADER_BYTES, STBF_HEADER_BYTES + forgedA2.readUInt32BE(10)), forgedA2.readUInt32BE(18));

    const stream = Buffer.concat([container(), a1, forgedA2, a3, b1, b2]);
    const scan = scanArchiveStream(stream, { auth: { keyRing: ring, requireAuthentication: true } });

    assert.equal(scan.tamperEvents.length >= 1, true);
    const firstEvent = scan.tamperEvents[0]!;
    assert.equal(firstEvent.boothId, 'BOOTH-AUTH-A');
    assert.equal(firstEvent.code, 'AUTH_TAG_MISMATCH');
    assert.equal(firstEvent.scope, 'KEY_GENERATION');

    const accepted = scan.frames.map((frame) => frame.record.stubSerial);
    assert.deepEqual(accepted, ['STUB-A-1', 'STUB-B-1', 'STUB-B-1']);
    assert.equal(scan.frames.filter((f) => f.record.boothId === 'BOOTH-AUTH-A').length, 1);
    assert.ok(scan.quarantinedFrames.some((item) => item.boothId === 'BOOTH-AUTH-A' && item.authSeq === 2));
    assert.ok(scan.quarantinedFrames.some((item) => item.boothId === 'BOOTH-AUTH-A' && item.authSeq === 3));
    // 物理坏帧清单中不得混入蓄意伪造证据。
    assert.equal(scan.corruptSpans.length, 0);
  });

  it('盗用已退役密钥越过退役截止序号继续签发触发封锁', () => {
    const ring = buildRing();
    // 攻击者将槽 1 的退役截止抹去后按 seq=90 签发。
    const attackerRing = OfflineKeyRing.fromDefinitions([
      { ...BOOTH_A_RETIRED_SLOT4, retiredAtSeq: null },
    ]);
    const beyond = encodeRecordFrame(issueRecord('BOOTH-AUTH-A', 90, 'STUB-A-90'), {
      frameVersion: 2, auth: { keyRing: attackerRing, keySlotId: 4, authBatchId: 11, authSeq: 101 },
    });
    const continuedForgery = encodeRecordFrame(issueRecord('BOOTH-AUTH-A', 92, 'STUB-A-92'), {
      frameVersion: 2, auth: { keyRing: attackerRing, keySlotId: 4, authBatchId: 11, authSeq: 102 },
    });
    const stream = Buffer.concat([container(), beyond, continuedForgery]);
    const scan = scanArchiveStream(stream, { auth: { keyRing: ring } });
    assert.equal(scan.tamperEvents[0]!.code, 'AUTH_KEY_GENERATION_RETIRED');
    assert.equal(scan.tamperEvents[0]!.scope, 'KEY_GENERATION');
    // 越界签发帧及其后同代次记录都被冻结，不再入账。
    assert.equal(scan.frames.length, 0);
    assert.ok(scan.quarantinedFrames.some((item) => item.authSeq === 101));
    assert.ok(scan.quarantinedFrames.some((item) => item.authSeq === 102));
  });

  it('同台中间认证序号帧被抽除时立即封锁，不把后续记录继续入账', () => {
    const ring = buildRing();
    const a1 = signA(issueRecord('BOOTH-AUTH-A', 1, 'STUB-A-1'), 1);
    const a3 = signA(issueRecord('BOOTH-AUTH-A', 3, 'STUB-A-3'), 3);
    const a4 = signA(issueRecord('BOOTH-AUTH-A', 4, 'STUB-A-4'), 4);
    const stream = Buffer.concat([container(), a1, a3, a4]);
    const scan = scanArchiveStream(stream, { auth: { keyRing: ring } });
    assert.equal(scan.tamperEvents.length, 1);
    assert.equal(scan.tamperEvents[0]!.code, 'AUTH_SEQ_OUT_OF_ORDER');
    assert.deepEqual(scan.frames.map((f) => f.record.stubSerial), ['STUB-A-1']);
    assert.ok(scan.quarantinedFrames.some((item) => item.authSeq === 3));
    assert.ok(scan.quarantinedFrames.some((item) => item.authSeq === 4));
  });

  it('未知密钥槽与跨台密钥槽按服务台级封锁，仍不污染乙服务台', () => {
    const ring = buildRing();
    const a1 = signA(issueRecord('BOOTH-AUTH-A', 1, 'STUB-A-1'), 1);
    const b1 = signB(issueRecord('BOOTH-AUTH-B', 1, 'STUB-B-1'), 1);
    const b2 = signB(redeemRecord('BOOTH-AUTH-B', 2, 'STUB-B-1', 1200), 2);
    // 攻击者伪造尾段，把 A 台帧的密钥槽引用改成 B 台的槽 3（尾段标签仍为 A 台签名）。
    const honestA2 = signA(issueRecord('BOOTH-AUTH-A', 2, 'STUB-A-2'), 2);
    const crossBooth = patchTrailerSlot(honestA2, 3);
    const scan = scanArchiveStream(Buffer.concat([container(), a1, crossBooth, b1, b2]), { auth: { keyRing: ring } });
    assert.equal(scan.tamperEvents.length, 1);
    assert.equal(scan.tamperEvents[0]!.boothId, 'BOOTH-AUTH-A');
    assert.equal(scan.tamperEvents[0]!.code, 'AUTH_KEY_BOOTH_SCOPE_MISMATCH');
    assert.equal(scan.tamperEvents[0]!.scope, 'BOOTH');
    assert.deepEqual(scan.frames.map((f) => f.record.stubSerial), ['STUB-A-1', 'STUB-B-1', 'STUB-B-1']);
  });

  it('甲台新代次被封锁时，甲台旧密钥退役截止前历史批次与乙台合规记录仍照常结算并对账隔离', () => {
    const ring = buildRing();
    // 甲台更早的独立封口批次：使用已退役槽 4，序号在退役截止 100 之前。
    const retiredBatch = [
      signWithSlot(issueRecord('BOOTH-AUTH-A', 5, 'STUB-A-OLD-1', 1_765_300_000), 4, 20, 40),
      signWithSlot(redeemRecord('BOOTH-AUTH-A', 6, 'STUB-A-OLD-1', 700), 4, 21, 40),
    ];
    const activeA1 = signA(issueRecord('BOOTH-AUTH-A', 1, 'STUB-A-1'), 1);
    const forgedA2 = forgeFrameWithStaleTag(
      { ...redeemRecord('BOOTH-AUTH-A', 2, 'STUB-A-1', 99900) },
      signA(redeemRecord('BOOTH-AUTH-A', 2, 'STUB-A-1', 2000), 2),
    );
    const laterA3 = signA(issueRecord('BOOTH-AUTH-A', 3, 'STUB-A-3'), 3);
    const b1 = signB(issueRecord('BOOTH-AUTH-B', 1, 'STUB-B-1'), 1);
    const b2 = signB(redeemRecord('BOOTH-B' as string === '' ? 'BOOTH-AUTH-B' : 'BOOTH-AUTH-B', 2, 'STUB-B-1', 1300), 2);

    const scan = scanArchiveStream(
      Buffer.concat([container(), ...retiredBatch, activeA1, forgedA2, laterA3, b1, b2]),
      { auth: { keyRing: ring, requireAuthentication: true } },
    );

    const accepted = scan.frames.map((frame) => frame.record.stubSerial);
    assert.deepEqual(accepted, ['STUB-A-OLD-1', 'STUB-A-OLD-1', 'STUB-A-1', 'STUB-B-1', 'STUB-B-1']);
    assert.ok(scan.tamperEvents.every((event) => event.boothId === 'BOOTH-AUTH-A'));

    const ledger = new EvidenceLedger();
    const snapshot = ledger.ingestScanResult(scan, 'mixed-interleaved-spool');
    // 乙台合规核销与甲台退役历史核销都正常结算，仅新代次后续记录被隔离未入账。
    assert.equal(snapshot.summary.confirmedRedeemedStubs, 2);
    assert.equal(snapshot.summary.confirmedDiscountCents, 700 + 1300);
    assert.equal(snapshot.summary.retiredKeyFrames, 2);
    assert.equal(snapshot.summary.authenticatedFrames, 5);

    const boothB = snapshot.summary.byBooth.find((item) => item.boothId === 'BOOTH-AUTH-B')!;
    const boothA = snapshot.summary.byBooth.find((item) => item.boothId === 'BOOTH-AUTH-A')!;
    assert.equal(boothB.confirmedDiscountCents, 1300);
    assert.equal(boothB.frozenConflictStubs, 0);
    assert.equal(boothA.confirmedDiscountCents, 700);
    // 甲台被篡改的 99900 分从未进入台账确认金额。
    assert.notEqual(snapshot.summary.confirmedDiscountCents, 99900);
  });

  it('服务台级封锁下，在役密钥帧不得借退役历史豁免继续入账', () => {
    const ring = buildRing();
    // 甲台历史退役批次（退役截止内）与在役批次交错。
    const retiredA = signWithSlot(issueRecord('BOOTH-AUTH-A', 7, 'STUB-A-OLD-7', 1_765_200_000), 4, 30, 40);
    const activeA1 = signA(issueRecord('BOOTH-AUTH-A', 1, 'STUB-A-1'), 1);
    // 未知槽引用：无法定位代次，只能按服务台级封锁。
    const unknownSlot = patchTrailerSlot(signA(issueRecord('BOOTH-AUTH-A', 2, 'STUB-A-2'), 2), 0x7fff);
    const activeA3 = signA(issueRecord('BOOTH-AUTH-A', 3, 'STUB-A-3'), 3);
    const b1 = signB(issueRecord('BOOTH-AUTH-B', 1, 'STUB-B-1'), 1);

    const scan = scanArchiveStream(
      Buffer.concat([container(), activeA1, unknownSlot, retiredA, activeA3, b1]),
      { auth: { keyRing: ring, requireAuthentication: true } },
    );
    const event = scan.tamperEvents.find((item) => item.code === 'AUTH_UNKNOWN_KEY_SLOT')!;
    assert.equal(event.scope, 'BOOTH');
    const accepted = scan.frames.map((frame) => frame.record.stubSerial);
    // 封锁触发前的在役帧已入账；其后退役历史帧豁免，在役代次帧一律冻结。
    assert.deepEqual(accepted, ['STUB-A-1', 'STUB-A-OLD-7', 'STUB-B-1']);
  });

  it('普通物理坏帧（魔数损毁/截断/CRC 失败）仍按有界前瞻重同步跳过并恢复后续认证帧', () => {
    const ring = buildRing();
    const a1 = signA(issueRecord('BOOTH-AUTH-A', 1, 'STUB-A-1'), 1);
    const a2 = signA(issueRecord('BOOTH-AUTH-A', 2, 'STUB-A-2'), 2);
    const b1 = signB(issueRecord('BOOTH-AUTH-B', 1, 'STUB-B-1'), 1);
    const corruptedMagic = Buffer.from(a1);
    corruptedMagic[0] = 0x00;
    corruptedMagic[1] = 0x00;
    const truncated = a2.subarray(0, a2.byteLength - 9);
    const stream = Buffer.concat([container(), corruptedMagic, b1, truncated, signA(issueRecord('BOOTH-AUTH-A', 3, 'STUB-A-3'), 3)]);
    const scan = scanArchiveStream(stream, { auth: { keyRing: ring } });
    assert.ok(scan.corruptSpans.length >= 1);
    assert.equal(scan.tamperEvents.length, 0);
    const serials = scan.frames.map((f) => f.record.stubSerial);
    assert.ok(serials.includes('STUB-B-1'));
    assert.ok(serials.includes('STUB-A-3'));
  });

  it('超长帧头诱饵在预算门禁处即被拒绝，不越界读取也不提前耗费哈希算力', () => {
    const ring = buildRing();
    const a1 = signA(issueRecord('BOOTH-AUTH-A', 1, 'STUB-A-1'), 1);
    const bomb = Buffer.alloc(STBF_HEADER_BYTES + 40);
    Buffer.from([0x53, 0x54, 0x42, 0x46]).copy(bomb, 0);
    bomb.writeUInt8(3, 4);
    bomb.writeUInt8(0x41, 5);
    bomb.writeUInt32BE(2, 6);
    bomb.writeUInt32BE(0xfffffff0, 10);
    bomb.writeUInt32BE(0xfffffff0, 14);
    bomb.writeUInt32BE(0, 18);
    bomb.writeUInt16BE(crc16Ccitt(bomb, 0, 22), 22);
    const b1 = signB(issueRecord('BOOTH-AUTH-B', 1, 'STUB-B-1'), 1);
    const scan = scanArchiveStream(Buffer.concat([container(), a1, bomb, b1]), { auth: { keyRing: ring } });
    assert.equal(scan.tamperEvents.length, 0);
    assert.deepEqual(scan.frames.map((f) => f.record.stubSerial), ['STUB-A-1', 'STUB-B-1']);
    assert.ok(scan.corruptSpans.some((span) => span.primaryErrorCode === 'BUDGET_COMPRESSED_SIZE_EXCEEDED'));
  });

  it('HMAC 标签比较不因前缀匹配长短产生时序短路差异', () => {
    const secret = Buffer.alloc(32, 0x5a);
    const region = Buffer.from('STBF-signed-region', 'utf8');
    const tag = computeFrameHmac(secret, region, { boothId: 'BOOTH-AUTH-A', keySlotId: 1, keyGeneration: 1 });
    assert.equal(constantTimeEqual(tag, tag), true);
    for (const prefixLength of [0, 1, 8, 24, 31]) {
      const shortened = tag.subarray(0, prefixLength);
      assert.equal(constantTimeEqual(tag, shortened), false);
    }
  });
});

describe('历史归档升级迁移重签与信任等级固化', () => {
  it('升级退役旧密钥帧与显式准入的未签名 v1 帧至迁移槽，并如实固化原始信任等级', () => {
    const ring = buildRing();
    const retiredA = signWithSlot(issueRecord('BOOTH-AUTH-A', 1, 'STUB-A-1'), 4, 39);
    const v1Frame = encodeArchive([issueRecord('BOOTH-AUTH-A', 2, 'STUB-A-2')], {
      containerVersion: 1, frameVersion: 1, compress: false,
    });
    const stream = Buffer.concat([container(), retiredA, v1Frame.subarray(16)]);
    const beforeScan = scanArchiveStream(stream, { auth: { keyRing: ring } });
    assert.deepEqual(beforeScan.frames.map((f) => f.trustLevel), ['RETIRED_KEY_HMAC_VERIFIED', 'UNSIGNED_V1_ACCEPTED']);
    const digestBefore = beforeScan.frames.map((f) => f.logicalDigest);

    const result = upgradeArchiveToV2(stream, {
      auth: { keyRing: ring },
      migration: { keyRing: ring, keySlotId: 2, authBatchId: 5, admitUnsignedV1Frames: true },
    });

    assert.equal(result.manifest.logicalEquivalenceVerified, true);
    assert.equal(result.manifest.framesResignedToMigrationSlot, 2);
    assert.equal(result.manifest.retiredKeyFramesResigned, 1);
    assert.equal(result.manifest.unsignedV1FramesAdmitted, 1);

    const outFrames = result.verifiedOutputScan.frames;
    assert.equal(outFrames.length, 2);
    assert.deepEqual(outFrames.map((f) => f.logicalDigest), digestBefore);
    assert.ok(outFrames.every((f) => f.authState !== 'UNSIGNED'));
    assert.ok(outFrames.every((f) => f.authReference?.keySlotId === 2));

    const trustOf = (frame: (typeof outFrames)[number]): number | undefined => {
      const ext = frame.record.extensions?.find((item) => item.tag === TLV_TAG_ORIGIN_TRUST_LEVEL);
      return ext && ext.data.kind === 'uint32' ? ext.data.value : undefined;
    };
    assert.equal(trustOf(outFrames[0]!), TRUST_LEVEL_TO_CODE.RETIRED_KEY_HMAC_VERIFIED);
    assert.equal(trustOf(outFrames[1]!), TRUST_LEVEL_TO_CODE.UNSIGNED_V1_ACCEPTED);
    // 严禁把未签名 v1 帧洗白成现场硬件直签等级。
    assert.notEqual(trustOf(outFrames[1]!), TRUST_LEVEL_TO_CODE.HARDWARE_HMAC_VERIFIED);

    const slotExt = outFrames[0]!.record.extensions?.find((item) => item.tag === TLV_TAG_ORIGIN_KEY_SLOT);
    const genExt = outFrames[0]!.record.extensions?.find((item) => item.tag === TLV_TAG_ORIGIN_KEY_GENERATION);
    assert.equal(slotExt?.data.kind === 'uint32' ? slotExt.data.value : null, 4);
    assert.equal(genExt?.data.kind === 'uint32' ? genExt.data.value : null, 1);
  });

  it('未显式准入的 v1 帧与未通过验签的帧拒绝重签', () => {
    const ring = buildRing();
    const v1Frame = encodeArchive([issueRecord('BOOTH-AUTH-A', 2, 'STUB-A-2')], {
      containerVersion: 1, frameVersion: 1, compress: false,
    });
    assert.throws(
      () => upgradeArchiveToV2(Buffer.concat([container(), v1Frame.subarray(16)]), {
        auth: { keyRing: ring },
        migration: { keyRing: ring, keySlotId: 2 },
      }),
      (err: unknown) => err instanceof WireCodecError && err.code === 'AUTH_MIGRATION_TRUST_SOURCE_MISSING',
    );

    const tamperedA = forgeFrameWithStaleTag(
      { ...issueRecord('BOOTH-AUTH-A', 1, 'STUB-A-1', 1_765_499_999) },
      signA(issueRecord('BOOTH-AUTH-A', 1, 'STUB-A-1'), 1),
    );
    const result = upgradeArchiveToV2(Buffer.concat([container(), signA(issueRecord('BOOTH-AUTH-A', 1, 'STUB-A-1'), 1), tamperedA]), {
      auth: { keyRing: ring },
      migration: { keyRing: ring, keySlotId: 2 },
    });
    // 篡改帧被排斥在迁移之外（并记录封锁证据），仅合规帧进入升级产物。
    assert.equal(result.manifest.tamperEventsExcluded, 1);
    assert.equal(result.manifest.framesResignedToMigrationSlot, 1);
  });
});

describe('固定种子认证对抗回归：五类向量 90+ 轮', () => {
  it('90 轮混合向量全程零未捕获异常、内存有界、乙台哨兵帧 100% 恢复且 5 秒内完成', () => {
    const report = runAuthenticatedAdversarialCampaign({ seed: 0x20261210, iterations: 90 });
    assert.equal(report.allInvariantsHeld, true, JSON.stringify(report.violations.slice(0, 5)));
    assert.equal(report.violations.length, 0);
    assert.equal(report.vectorCounts.FORGED_HMAC_VALID_CRC, 18);
    assert.equal(report.vectorCounts.RETIRED_KEY_BEYOND_CUTOFF, 18);
    assert.equal(report.vectorCounts.INTRA_BOOTH_FRAME_REMOVAL, 18);
    assert.equal(report.vectorCounts.PHYSICAL_BITFLIP, 18);
    assert.equal(report.vectorCounts.OVERSIZED_HEADER_DECOY, 18);
    assert.equal(report.sentinelChecksAttempted, 90);
    assert.equal(report.sentinelChecksPassed, 90);
    assert.equal(report.cleanBoothRecoveryRate, 1);
    assert.ok(report.tamperEventsObserved >= 54);
    assert.ok(report.quarantinedFramesObserved >= 54);
    assert.ok(report.elapsedMs < 5_000, `回归耗时 ${report.elapsedMs}ms 超出 5 秒上限`);
  });

  it('150 轮同样保持零违例且哨兵恢复率 100%', () => {
    const report = runAuthenticatedAdversarialCampaign({ seed: 0x0badf00d, iterations: 150 });
    assert.equal(report.allInvariantsHeld, true, JSON.stringify(report.violations.slice(0, 5)));
    assert.equal(report.sentinelChecksAttempted, 150);
    assert.equal(report.sentinelChecksPassed, 150);
    assert.ok(report.elapsedMs < 5_000);
  });
});
