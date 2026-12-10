import { canonicalLogicalDigest, sha256Hex } from '../protocol/checksum';
import {
  CODE_TO_TRUST_LEVEL, DecodeBudget, DecodeErrorCode, FrameAuthState, FrameTrustLevel,
  resolveDecodeBudget, ScalarTlvEntry, StubRecord, TLV_TAG_ORIGIN_KEY_GENERATION,
  TLV_TAG_ORIGIN_KEY_SLOT, TLV_TAG_ORIGIN_TRUST_LEVEL, TLV_TAG_REAUTH_MIGRATION_SLOT,
  TLV_TAG_SOURCE_OFFSET, TLV_TAG_UPGRADED_FROM_V1, TRUST_LEVEL_TO_CODE, WireCodecError,
  WireFrameEnvelope,
} from '../protocol/constants';
import { OfflineKeyRing } from '../auth/keyring';
import { AuthScanPolicy } from './resyncScanner';
import { encodeArchive } from './frameCodec';
import { ArchiveScanResult, scanArchiveStream } from './resyncScanner';

export interface BypassedSpanEntry {
  readonly startOffset: number;
  readonly endOffset: number;
  readonly skippedBytes: number;
  readonly errorCode: DecodeErrorCode;
  readonly rawSpanSha256: string;
  readonly resynced: boolean;
}

export interface BypassCorruptionManifest {
  readonly sourceArchiveSha256: string;
  readonly upgradedArchiveSha256: string;
  readonly sourceContainerVersion: 1 | 2 | null;
  readonly targetContainerVersion: 2;
  readonly v1FramesUpgraded: number;
  readonly v2FramesRetained: number;
  readonly totalOutputFrames: number;
  readonly totalBypassedBytes: number;
  readonly logicalEquivalenceVerified: boolean;
  readonly bypassedSpans: readonly BypassedSpanEntry[];
  /** 迁移重签统计；未指定迁移目标槽时为 0。 */
  readonly framesResignedToMigrationSlot: number;
  readonly retiredKeyFramesResigned: number;
  readonly unsignedV1FramesAdmitted: number;
  readonly tamperEventsExcluded: number;
  readonly migrationTargetSlotId: number | null;
  readonly originTrustHistogram: Readonly<Record<FrameTrustLevel, number>>;
}

export interface MigrationTarget {
  readonly keyRing: OfflineKeyRing;
  readonly keySlotId: number;
  readonly authBatchId?: number;
  /** 迁移重签起始认证序号，必须落在目标槽 [effectiveFromSeq, retiredAtSeq] 窗口内。 */
  readonly authStartSeq?: number;
  /** 显式准入历史未签名 v1 帧；默认 false，未准入者将被拒绝。 */
  readonly admitUnsignedV1Frames?: boolean;
}

export interface UpgradeArchiveOptions {
  readonly allowBypassCorruptSpans?: boolean;
  readonly attachProvenanceTlv?: boolean;
  readonly compress?: boolean;
  readonly venueEpochOverride?: number;
  readonly createdAtSecOverride?: number;
  readonly budget?: Partial<DecodeBudget>;
  /** 源归档验签策略（退役旧密钥帧需要提供密钥环）。 */
  readonly auth?: AuthScanPolicy;
  /** 迁移重签目标密钥槽。 */
  readonly migration?: MigrationTarget;
}

export interface ArchiveUpgradeResult {
  readonly upgradedBuffer: Buffer;
  readonly sourceScan: ArchiveScanResult;
  readonly verifiedOutputScan: ArchiveScanResult;
  readonly manifest: BypassCorruptionManifest;
}

const AUTHENTICATED_TRUST: ReadonlySet<FrameTrustLevel> = new Set<FrameTrustLevel>([
  'HARDWARE_HMAC_VERIFIED',
  'RETIRED_KEY_HMAC_VERIFIED',
  'UPGRADED_REAUTHENTICATED',
]);

function emptyTrustHistogram(): Record<FrameTrustLevel, number> {
  return {
    HARDWARE_HMAC_VERIFIED: 0,
    RETIRED_KEY_HMAC_VERIFIED: 0,
    UNSIGNED_V1_ACCEPTED: 0,
    UPGRADED_REAUTHENTICATED: 0,
    UNTRUSTED: 0,
  };
}

function originTrustCode(envelope: WireFrameEnvelope): number {
  const code = TRUST_LEVEL_TO_CODE[envelope.trustLevel];
  if (code === undefined || envelope.trustLevel === 'UNTRUSTED') {
    throw new WireCodecError(
      'AUTH_MIGRATION_TRUST_SOURCE_MISSING',
      `帧 #${envelope.frameIndex} 缺少可信原始验签等级，禁止升级重签`,
      envelope.startOffset,
    );
  }
  return code;
}

function mergeUpgradeProvenanceExtensions(
  envelope: WireFrameEnvelope,
  attachProvenanceTlv: boolean,
  budget: DecodeBudget,
  migration: { readonly keySlotId: number } | null,
): readonly ScalarTlvEntry[] | undefined {
  const existing = envelope.record.extensions ? [...envelope.record.extensions] : [];
  if (!attachProvenanceTlv) {
    return existing.length > 0 ? existing : undefined;
  }
  const existingTags = new Set(existing.map((item) => item.tag));
  const appendIfAbsent = (entry: ScalarTlvEntry): void => {
    if (existingTags.has(entry.tag) || existing.length >= budget.maxTlvCount) return;
    existing.push(entry);
    existingTags.add(entry.tag);
  };

  if (envelope.frameVersion === 1) {
    appendIfAbsent({ tag: TLV_TAG_UPGRADED_FROM_V1, data: { kind: 'uint32', value: 1 } });
    if (envelope.startOffset <= 0xffffffff) {
      appendIfAbsent({ tag: TLV_TAG_SOURCE_OFFSET, data: { kind: 'uint32', value: envelope.startOffset >>> 0 } });
    }
  }

  if (migration) {
    // 受签名保护的溯源：如实固化最初验签信任等级与来源密钥槽/代次，严禁洗白。
    appendIfAbsent({
      tag: TLV_TAG_ORIGIN_TRUST_LEVEL,
      data: { kind: 'uint32', value: originTrustCode(envelope) },
    });
    if (envelope.authReference) {
      appendIfAbsent({ tag: TLV_TAG_ORIGIN_KEY_SLOT, data: { kind: 'uint32', value: envelope.authReference.keySlotId } });
      appendIfAbsent({
        tag: TLV_TAG_ORIGIN_KEY_GENERATION,
        data: { kind: 'uint32', value: envelope.authReference.keyGeneration },
      });
    }
    appendIfAbsent({
      tag: TLV_TAG_REAUTH_MIGRATION_SLOT,
      data: { kind: 'uint32', value: migration.keySlotId },
    });
  }
  return existing.length > 0 ? existing : undefined;
}

function toUpgradedV2Record(
  envelope: WireFrameEnvelope,
  attachProvenanceTlv: boolean,
  budget: DecodeBudget,
  migration: { readonly keySlotId: number } | null,
): StubRecord {
  const mergedExtensions = mergeUpgradeProvenanceExtensions(envelope, attachProvenanceTlv, budget, migration);
  const base = envelope.record;
  const candidate: StubRecord = {
    boothId: base.boothId,
    recordSeq: base.recordSeq,
    operation: base.operation,
    stubSerial: base.stubSerial,
    eventTimestampSec: base.eventTimestampSec,
    ...(base.seatZone !== undefined ? { seatZone: base.seatZone } : {}),
    ...(base.perkCode !== undefined ? { perkCode: base.perkCode } : {}),
    ...(base.discountCents !== undefined ? { discountCents: base.discountCents } : {}),
    ...(base.noteText !== undefined ? { noteText: base.noteText } : {}),
    ...(base.sealedCount !== undefined ? { sealedCount: base.sealedCount } : {}),
    ...(mergedExtensions !== undefined ? { extensions: mergedExtensions } : {}),
  };
  if (canonicalLogicalDigest(candidate) !== envelope.logicalDigest) {
    throw new WireCodecError('PAYLOAD_DOMAIN_CONSTRAINT', `帧 #${envelope.frameIndex} 升级后逻辑摘要不一致`, envelope.startOffset);
  }
  return candidate;
}

export function upgradeArchiveToV2(input: Uint8Array, options?: UpgradeArchiveOptions): ArchiveUpgradeResult {
  const budget = resolveDecodeBudget(options?.budget);
  const allowBypass = options?.allowBypassCorruptSpans ?? true;
  const attachProvenanceTlv = options?.attachProvenanceTlv ?? true;
  const compress = options?.compress ?? true;
  const migration = options?.migration ?? null;

  const sourceScan = scanArchiveStream(input, {
    resyncOnCorruption: allowBypass,
    budget,
    ...(options?.auth ? { auth: options.auth } : {}),
  });
  if (!allowBypass && !sourceScan.isClean) {
    const firstFault = sourceScan.corruptSpans[0];
    throw new WireCodecError(
      firstFault ? firstFault.primaryErrorCode : 'CONTAINER_BAD_MAGIC',
      '严格升级模式下输入归档存在损坏区间，拒绝旁路升级',
      firstFault ? firstFault.startOffset : 0,
    );
  }

  const originTrustHistogram = emptyTrustHistogram();
  for (const frame of sourceScan.frames) originTrustHistogram[frame.trustLevel] += 1;

  if (migration) {
    const slotsById = new Map<string, WireFrameEnvelope[]>();
    for (const frame of sourceScan.frames) {
      const existing = slotsById.get(frame.record.boothId);
      if (existing) existing.push(frame);
      else slotsById.set(frame.record.boothId, [frame]);
    }
    if (slotsById.size > 1) {
      throw new WireCodecError(
        'AUTH_KEY_BOOTH_SCOPE_MISMATCH',
        `迁移目标槽 ${migration.keySlotId} 只能覆盖单一服务台，输入含 ${[...slotsById.keys()].join(',')}`,
      );
    }
    for (const frame of sourceScan.frames) {
      if (frame.trustLevel === 'UNTRUSTED') {
        throw new WireCodecError('AUTH_MIGRATION_TRUST_SOURCE_MISSING', `帧 #${frame.frameIndex} 未通过验签，禁止重签`, frame.startOffset);
      }
      if (frame.trustLevel === 'UNSIGNED_V1_ACCEPTED' && !migration.admitUnsignedV1Frames) {
        throw new WireCodecError(
          'AUTH_MIGRATION_TRUST_SOURCE_MISSING',
          `历史未签名 v1 帧 #${frame.frameIndex} 未经显式准入，拒绝重签`,
          frame.startOffset,
        );
      }
    }
    if (sourceScan.frames.length > 0) {
      migration.keyRing.requireMigrationSlot(migration.keySlotId, sourceScan.frames[0]!.record.boothId);
    } else if (!migration.keyRing.hasSlot(migration.keySlotId)) {
      throw new WireCodecError('AUTH_UNKNOWN_KEY_SLOT', `迁移目标槽 ${migration.keySlotId} 不存在`);
    }
  } else {
    // 无迁移目标时无法为已签名帧重签：禁止把认证帧降级为未签名帧，避免洗白。
    const signedFrame = sourceScan.frames.find((frame) => AUTHENTICATED_TRUST.has(frame.trustLevel));
    if (signedFrame) {
      throw new WireCodecError(
        'AUTH_MIGRATION_TARGET_INVALID',
        `源归档包含已认证帧 #${signedFrame.frameIndex}，必须指定迁移目标密钥槽才能升级`,
        signedFrame.startOffset,
      );
    }
  }

  let v1FramesUpgraded = 0;
  let v2FramesRetained = 0;
  let retiredKeyFramesResigned = 0;
  let unsignedV1FramesAdmitted = 0;
  const upgradedRecords: StubRecord[] = [];
  for (const frame of sourceScan.frames) {
    if (frame.frameVersion === 1) v1FramesUpgraded += 1;
    else v2FramesRetained += 1;
    if (migration) {
      if (frame.trustLevel === 'RETIRED_KEY_HMAC_VERIFIED') retiredKeyFramesResigned += 1;
      if (frame.trustLevel === 'UNSIGNED_V1_ACCEPTED') unsignedV1FramesAdmitted += 1;
    }
    upgradedRecords.push(toUpgradedV2Record(frame, attachProvenanceTlv, budget, migration ? { keySlotId: migration.keySlotId } : null));
  }

  const upgradedBuffer = encodeArchive(upgradedRecords, {
    containerVersion: 2,
    frameVersion: 2,
    compress,
    venueEpoch: options?.venueEpochOverride ?? sourceScan.containerHeader?.venueEpoch ?? 1,
    createdAtSec: options?.createdAtSecOverride ?? sourceScan.containerHeader?.createdAtSec ?? 1_765_360_000,
    budget,
    ...(migration ? {
      auth: {
        keyRing: migration.keyRing,
        keySlotId: migration.keySlotId,
        authBatchId: migration.authBatchId ?? 1,
        authSeq: migration.authStartSeq ?? (migration.keyRing.getSlot(migration.keySlotId)?.effectiveFromSeq ?? 1),
      },
      authBatchId: migration.authBatchId ?? 1,
      authStartSeq: migration.authStartSeq ?? (migration.keyRing.getSlot(migration.keySlotId)?.effectiveFromSeq ?? 1),
    } : {}),
  });

  const verifiedOutputScan = scanArchiveStream(upgradedBuffer, {
    resyncOnCorruption: false,
    budget,
    ...(migration ? {
      auth: {
        keyRing: migration.keyRing,
        requireAuthentication: true,
        tamperPolicy: 'quarantine' as const,
      },
    } : {}),
  });
  if (!verifiedOutputScan.isClean || verifiedOutputScan.frames.length !== sourceScan.frames.length) {
    throw new WireCodecError('PAYLOAD_DOMAIN_CONSTRAINT', '升级产物自检失败：输出 v2 容器未能无损通过干净重扫');
  }

  for (let i = 0; i < sourceScan.frames.length; i += 1) {
    const outFrame = verifiedOutputScan.frames[i]!;
    if (outFrame.frameVersion !== 2 || outFrame.logicalDigest !== sourceScan.frames[i]!.logicalDigest) {
      throw new WireCodecError('PAYLOAD_DOMAIN_CONSTRAINT', `升级产物第 ${i} 帧逻辑摘要与源帧不匹配`, outFrame.startOffset);
    }
    if (migration) {
      if (outFrame.authState === 'UNSIGNED') {
        throw new WireCodecError('AUTH_MIGRATION_TARGET_INVALID', `迁移产物第 ${i} 帧未携带认证标签`, outFrame.startOffset);
      }
      if (outFrame.authReference?.keySlotId !== migration.keySlotId) {
        throw new WireCodecError('AUTH_MIGRATION_TARGET_INVALID', `迁移产物第 ${i} 帧未使用目标密钥槽`, outFrame.startOffset);
      }
      const originTrust = outFrame.record.extensions?.find((entry) => entry.tag === TLV_TAG_ORIGIN_TRUST_LEVEL);
      if (!originTrust || originTrust.data.kind !== 'uint32') {
        throw new WireCodecError('AUTH_MIGRATION_TRUST_SOURCE_MISSING', `迁移产物第 ${i} 帧缺少受保护的原始信任等级`, outFrame.startOffset);
      }
    }
  }

  const bypassedSpans: BypassedSpanEntry[] = sourceScan.corruptSpans.map((span) => ({
    startOffset: span.startOffset,
    endOffset: span.endOffset,
    skippedBytes: span.skippedBytes,
    errorCode: span.primaryErrorCode,
    rawSpanSha256: span.rawSpanSha256,
    resynced: span.resynced,
  }));

  return {
    upgradedBuffer,
    sourceScan,
    verifiedOutputScan,
    manifest: {
      sourceArchiveSha256: sourceScan.archiveSha256,
      upgradedArchiveSha256: sha256Hex(upgradedBuffer),
      sourceContainerVersion: sourceScan.containerHeader?.containerVersion ?? null,
      targetContainerVersion: 2,
      v1FramesUpgraded,
      v2FramesRetained,
      totalOutputFrames: verifiedOutputScan.frames.length,
      totalBypassedBytes: bypassedSpans.reduce((acc, item) => acc + item.skippedBytes, 0),
      logicalEquivalenceVerified: true,
      bypassedSpans,
      framesResignedToMigrationSlot: migration ? upgradedRecords.length : 0,
      retiredKeyFramesResigned,
      unsignedV1FramesAdmitted,
      tamperEventsExcluded: sourceScan.tamperEvents.length,
      migrationTargetSlotId: migration ? migration.keySlotId : null,
      originTrustHistogram,
    },
  };
}

export type { FrameAuthState, CODE_TO_TRUST_LEVEL };
