import { OfflineKeyRing } from '../auth/keyring';
import { TamperQuarantine } from '../auth/quarantine';
import { crc16Ccitt } from '../protocol/checksum';
import {
  DecodeBudget, FRAME_FLAG_AUTHENTICATED, resolveDecodeBudget, STBF_HEADER_BYTES,
  STBF_MAGIC_BYTES, StubRecord,
} from '../protocol/constants';
import { encodeContainerHeader, encodeRecordFrame } from '../wire/frameCodec';
import { scanArchiveStream } from '../wire/resyncScanner';
import { DeterministicPrng } from './fuzzCampaign';

export type AuthenticatedVectorKind =
  | 'FORGED_HMAC_VALID_CRC'
  | 'RETIRED_KEY_BEYOND_CUTOFF'
  | 'INTRA_BOOTH_FRAME_REMOVAL'
  | 'PHYSICAL_BITFLIP'
  | 'OVERSIZED_HEADER_DECOY';

const ALL_AUTH_VECTORS: readonly AuthenticatedVectorKind[] = [
  'FORGED_HMAC_VALID_CRC',
  'RETIRED_KEY_BEYOND_CUTOFF',
  'INTRA_BOOTH_FRAME_REMOVAL',
  'PHYSICAL_BITFLIP',
  'OVERSIZED_HEADER_DECOY',
];

export interface AuthenticatedCampaignConfig {
  readonly seed: number;
  readonly iterations: number;
  readonly budget?: Partial<DecodeBudget>;
}

export interface AuthenticatedViolation {
  readonly iteration: number;
  readonly vectorKind: AuthenticatedVectorKind;
  readonly reason: string;
}

export interface AuthenticatedCampaignReport {
  readonly seed: number;
  readonly iterations: number;
  readonly vectorCounts: Readonly<Record<AuthenticatedVectorKind, number>>;
  readonly sentinelChecksAttempted: number;
  readonly sentinelChecksPassed: number;
  readonly cleanBoothRecoveryRate: number;
  readonly tamperEventsObserved: number;
  readonly quarantinedFramesObserved: number;
  readonly maxObservedFrameBytes: number;
  readonly elapsedMs: number;
  readonly allInvariantsHeld: boolean;
  readonly violations: readonly AuthenticatedViolation[];
}

const ACTIVE_SLOT_A = 1;
const RETIRED_SLOT_A = 4;
const ACTIVE_SLOT_B = 3;
const RETIRED_CUTOFF_SEQ = 100;
const BATCH_A = 0x51;
const BATCH_B = 0x62;

export function buildAuthenticatedKeyRing(seed: number): OfflineKeyRing {
  const prng = new DeterministicPrng(seed ^ 0x5a17c0de);
  const secretA = prng.nextBytes(32);
  const secretRetired = prng.nextBytes(32);
  const secretB = prng.nextBytes(32);
  return OfflineKeyRing.fromDefinitions([
    { slotId: ACTIVE_SLOT_A, boothId: 'BOOTH-AUTH-A', keyGeneration: 2, effectiveFromSeq: 1, retiredAtSeq: null, secret: secretA },
    { slotId: RETIRED_SLOT_A, boothId: 'BOOTH-AUTH-A', keyGeneration: 1, effectiveFromSeq: 1, retiredAtSeq: RETIRED_CUTOFF_SEQ, secret: secretRetired },
    { slotId: ACTIVE_SLOT_B, boothId: 'BOOTH-AUTH-B', keyGeneration: 1, effectiveFromSeq: 1, retiredAtSeq: null, secret: secretB },
  ]);
}

function recordsFor(seed: number, iteration: number): { readonly a: StubRecord[]; readonly b: StubRecord[] } {
  const a: StubRecord[] = [
    { boothId: 'BOOTH-AUTH-A', recordSeq: 1, operation: 'ISSUE_STUB', stubSerial: `STUB-A-${seed}-${iteration}-1`, eventTimestampSec: 1_765_500_000 + iteration, seatZone: 'ZONE-A' },
    { boothId: 'BOOTH-AUTH-A', recordSeq: 2, operation: 'REDEEM_PERK', stubSerial: `STUB-A-${seed}-${iteration}-1`, eventTimestampSec: 1_765_500_100 + iteration, perkCode: 'PERK-A-800', discountCents: 800 },
    { boothId: 'BOOTH-AUTH-A', recordSeq: 3, operation: 'AMEND_NOTE', stubSerial: `STUB-A-${seed}-${iteration}-1`, eventTimestampSec: 1_765_500_200 + iteration, noteText: '第二观赛现场离线核销备注' },
    { boothId: 'BOOTH-AUTH-A', recordSeq: 4, operation: 'ISSUE_STUB', stubSerial: `STUB-A-${seed}-${iteration}-2`, eventTimestampSec: 1_765_500_300 + iteration, seatZone: 'ZONE-A' },
  ];
  const b: StubRecord[] = [
    { boothId: 'BOOTH-AUTH-B', recordSeq: 1, operation: 'ISSUE_STUB', stubSerial: `STUB-B-${seed}-${iteration}-1`, eventTimestampSec: 1_765_500_010 + iteration, seatZone: 'ZONE-B' },
    { boothId: 'BOOTH-AUTH-B', recordSeq: 2, operation: 'REDEEM_PERK', stubSerial: `STUB-B-${seed}-${iteration}-1`, eventTimestampSec: 1_765_500_110 + iteration, perkCode: 'PERK-B-900', discountCents: 900 },
  ];
  return { a, b };
}

function signA(ring: OfflineKeyRing, record: StubRecord, authSeq: number, slot = ACTIVE_SLOT_A): Buffer {
  return encodeRecordFrame(record, {
    frameVersion: 2,
    auth: { keyRing: ring, keySlotId: slot, authBatchId: BATCH_A, authSeq },
  });
}

function signB(ring: OfflineKeyRing, record: StubRecord, authSeq: number): Buffer {
  return encodeRecordFrame(record, {
    frameVersion: 2,
    auth: { keyRing: ring, keySlotId: ACTIVE_SLOT_B, authBatchId: BATCH_B, authSeq },
  });
}

/** 用篡改后的业务记录重建合法外层结构与双层 CRC，再粘回原标签。 */
function forgeWithStaleTag(tampered: StubRecord, original: Buffer): Buffer {
  const rebuilt = encodeRecordFrame(tampered, { frameVersion: 2, compress: true });
  const bodyLength = rebuilt.readUInt32BE(10);
  const trailer = original.subarray(STBF_HEADER_BYTES + original.readUInt32BE(10));
  const out = Buffer.alloc(STBF_HEADER_BYTES + bodyLength + trailer.length);
  rebuilt.copy(out, 0);
  out.writeUInt8(3, 4);
  out.writeUInt8(out.readUInt8(5) | FRAME_FLAG_AUTHENTICATED, 5);
  out.writeUInt16BE(crc16Ccitt(out, 0, 22), 22);
  trailer.copy(out, STBF_HEADER_BYTES + bodyLength);
  return out;
}

function oversizedHeaderDecoy(): Buffer {
  const decoy = Buffer.alloc(STBF_HEADER_BYTES + 16);
  STBF_MAGIC_BYTES.copy(decoy, 0);
  decoy.writeUInt8(3, 4);
  decoy.writeUInt8(FRAME_FLAG_AUTHENTICATED | 0x02, 5);
  decoy.writeUInt32BE(1, 6);
  decoy.writeUInt32BE(0xfffffff0, 10);
  decoy.writeUInt32BE(0xfffffff0, 14);
  decoy.writeUInt32BE(0, 18);
  decoy.writeUInt16BE(crc16Ccitt(decoy, 0, 22), 22);
  return decoy;
}

export function runAuthenticatedAdversarialCampaign(config: AuthenticatedCampaignConfig): AuthenticatedCampaignReport {
  const startedAt = process.hrtime.bigint();
  const budget = resolveDecodeBudget(config.budget);
  const prng = new DeterministicPrng(config.seed ^ 0xa11ce);
  const ring = buildAuthenticatedKeyRing(config.seed);

  const vectorCounts: Record<AuthenticatedVectorKind, number> = {
    FORGED_HMAC_VALID_CRC: 0,
    RETIRED_KEY_BEYOND_CUTOFF: 0,
    INTRA_BOOTH_FRAME_REMOVAL: 0,
    PHYSICAL_BITFLIP: 0,
    OVERSIZED_HEADER_DECOY: 0,
  };
  const violations: AuthenticatedViolation[] = [];
  let sentinelChecksAttempted = 0;
  let sentinelChecksPassed = 0;
  let tamperEventsObserved = 0;
  let quarantinedFramesObserved = 0;
  let maxObservedFrameBytes = 0;

  for (let iteration = 0; iteration < config.iterations; iteration += 1) {
    const vectorKind = ALL_AUTH_VECTORS[iteration % ALL_AUTH_VECTORS.length]!;
    vectorCounts[vectorKind] += 1;
    const { a, b } = recordsFor(config.seed, iteration);

    const sentinelRecord: StubRecord = {
      boothId: 'BOOTH-AUTH-B', recordSeq: 900 + iteration, operation: 'ISSUE_STUB',
      stubSerial: `STUB-SENTINEL-B-${config.seed >>> 0}-${iteration}`,
      eventTimestampSec: 1_765_600_000 + iteration, seatZone: 'ZONE-SENTINEL-B',
    };

    const aFrames = a.map((record, idx) => signA(ring, record, idx + 1));
    const bFrames = b.map((record, idx) => signB(ring, record, idx + 1));
    // 哨兵帧继续沿用 B 台的认证序号，避免制造人为序号断裂。
    const sentinel = signB(ring, sentinelRecord, bFrames.length + 1);

    let frames: Buffer[];
    let expectSentinel = true;

    if (vectorKind === 'FORGED_HMAC_VALID_CRC') {
      const forgedRecord: StubRecord = {
        ...a[1]!, operation: 'REDEEM_PERK', perkCode: 'PERK-FORGED-MAX', discountCents: 4_999_999,
      };
      const forged = forgeWithStaleTag(forgedRecord, aFrames[1]!);
      frames = [aFrames[0]!, forged, aFrames[2]!, aFrames[3]!, bFrames[0]!, bFrames[1]!, sentinel];
    } else if (vectorKind === 'RETIRED_KEY_BEYOND_CUTOFF') {
      // 攻击者抹除退役截止后继续用退役旧密钥签发。
      const attackerRing = OfflineKeyRing.fromDefinitions([
        { slotId: RETIRED_SLOT_A, boothId: 'BOOTH-AUTH-A', keyGeneration: 1, effectiveFromSeq: 1, retiredAtSeq: null, secret: ring.getSlot(RETIRED_SLOT_A)!.secret },
      ]);
      const beyondSeq = RETIRED_CUTOFF_SEQ + 1 + prng.nextInt(64);
      const beyondRecord: StubRecord = {
        ...a[3]!, boothId: 'BOOTH-AUTH-A', recordSeq: 200 + iteration,
        stubSerial: `STUB-FORGED-RETIRED-${iteration}`, eventTimestampSec: 1_765_510_000 + iteration,
      };
      const beyond = encodeRecordFrame(beyondRecord, {
        frameVersion: 2, auth: { keyRing: attackerRing, keySlotId: RETIRED_SLOT_A, authBatchId: BATCH_A, authSeq: beyondSeq },
      });
      frames = [aFrames[0]!, aFrames[1]!, beyond, bFrames[0]!, bFrames[1]!, sentinel];
    } else if (vectorKind === 'INTRA_BOOTH_FRAME_REMOVAL') {
      // 抽除 A 台认证序号 3 的中间帧。
      frames = [aFrames[0]!, aFrames[1]!, aFrames[3]!, bFrames[0]!, bFrames[1]!, sentinel];
    } else if (vectorKind === 'PHYSICAL_BITFLIP') {
      // 位翻转只落在 CRC16/CRC32C 覆盖的帧头或帧体区域，属于可检出的普通物理损坏；
      // 落在 HMAC 标签内的翻转在密码学上与伪造不可区分，不纳入“物理坏帧”建模。
      const damaged = Buffer.from(aFrames[2]!);
      const bodyLength = damaged.readUInt32BE(10);
      const flipAt = prng.nextInt(1) === 0
        ? STBF_HEADER_BYTES + prng.nextInt(bodyLength)
        : 4 + prng.nextInt(STBF_HEADER_BYTES - 4);
      damaged[flipAt] ^= (1 << prng.nextInt(8)) & 0xff;
      frames = [aFrames[0]!, aFrames[1]!, damaged, aFrames[3]!, bFrames[0]!, bFrames[1]!, sentinel];
    } else {
      frames = [aFrames[0]!, oversizedHeaderDecoy(), bFrames[0]!, aFrames[2]!, bFrames[1]!, sentinel];
    }

    const stream = Buffer.concat([encodeContainerHeader({ containerVersion: 2, venueEpoch: 21, requiresAuthentication: true }), ...frames]);
    try {
      const quarantine = new TamperQuarantine();
      const scan = scanArchiveStream(stream, {
        resyncOnCorruption: true,
        budget,
        auth: { keyRing: ring, requireAuthentication: true, quarantine, tamperPolicy: 'quarantine' },
      });

      tamperEventsObserved += scan.tamperEvents.length;
      quarantinedFramesObserved += scan.quarantinedFrames.length;
      for (const frame of scan.frames) {
        const rawLength = frame.endOffset - frame.startOffset;
        if (rawLength > maxObservedFrameBytes) maxObservedFrameBytes = rawLength;
        const ceiling = budget.maxFrameCompressedBytes + STBF_HEADER_BYTES + budget.maxAuthTrailerBytes;
        if (rawLength > ceiling) {
          violations.push({ iteration, vectorKind, reason: `单帧原始长度 ${rawLength} 超出认证帧内存预算 ${ceiling}` });
        }
      }

      if (expectSentinel) {
        sentinelChecksAttempted += 1;
        if (scan.frames.some((frame) => frame.record.stubSerial === sentinelRecord.stubSerial)) {
          sentinelChecksPassed += 1;
        } else {
          violations.push({ iteration, vectorKind, reason: `未受污染服务台尾随哨兵帧 ${sentinelRecord.stubSerial} 未被恢复` });
        }
      }

      // 未受污染服务台 B 的合规帧必须全部结算，单台封锁不得牵连整卷。
      const recoveredB = scan.frames.filter((frame) => frame.record.boothId === 'BOOTH-AUTH-B').length;
      if (recoveredB < 2) {
        violations.push({ iteration, vectorKind, reason: `乙服务台合规帧恢复数 ${recoveredB} < 2` });
      }

      if (vectorKind === 'FORGED_HMAC_VALID_CRC') {
        if (!scan.tamperEvents.some((event) => event.code === 'AUTH_TAG_MISMATCH')) {
          violations.push({ iteration, vectorKind, reason: '合法 CRC 伪造 MAC 未被识别为蓄意篡改' });
        }
        const aSerialsAccepted = scan.frames
          .filter((frame) => frame.record.boothId === 'BOOTH-AUTH-A')
          .map((frame) => frame.record.recordSeq);
        if (aSerialsAccepted.some((seq) => seq > a[1]!.recordSeq)) {
          violations.push({ iteration, vectorKind, reason: '被封锁服务台在篡改帧之后的记录仍被入账' });
        }
      } else if (vectorKind === 'RETIRED_KEY_BEYOND_CUTOFF') {
        if (!scan.tamperEvents.some((event) => event.code === 'AUTH_KEY_GENERATION_RETIRED')) {
          violations.push({ iteration, vectorKind, reason: '越界退役密钥签发未被识别' });
        }
      } else if (vectorKind === 'INTRA_BOOTH_FRAME_REMOVAL') {
        if (!scan.tamperEvents.some((event) => event.code === 'AUTH_SEQ_OUT_OF_ORDER')) {
          violations.push({ iteration, vectorKind, reason: '同台抽帧未被识别为认证序号断裂' });
        }
      } else if (vectorKind === 'PHYSICAL_BITFLIP') {
        if (scan.tamperEvents.length > 0) {
          violations.push({ iteration, vectorKind, reason: '随机物理位翻转被误判为蓄意篡改' });
        }
      } else if (scan.tamperEvents.length > 0) {
        violations.push({ iteration, vectorKind, reason: '超长帧头诱饵被误判为蓄意篡改' });
      }
    } catch (err) {
      violations.push({ iteration, vectorKind, reason: `未捕获异常: ${err instanceof Error ? err.message : String(err)}` });
    }
  }

  const elapsedMs = Number(process.hrtime.bigint() - startedAt) / 1_000_000;
  return {
    seed: config.seed >>> 0,
    iterations: config.iterations,
    vectorCounts,
    sentinelChecksAttempted,
    sentinelChecksPassed,
    cleanBoothRecoveryRate: sentinelChecksAttempted === 0 ? 1 : sentinelChecksPassed / sentinelChecksAttempted,
    tamperEventsObserved,
    quarantinedFramesObserved,
    maxObservedFrameBytes,
    elapsedMs,
    allInvariantsHeld: violations.length === 0,
    violations,
  };
}
