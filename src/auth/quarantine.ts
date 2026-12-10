import { DecodeErrorCode, WireCodecError } from '../protocol/constants';
import { hexSlicePreview, sha256Hex } from '../protocol/checksum';
import { FrameAuthReference, FrameTrustLevel } from '../protocol/constants';

export type TamperScopeKind = 'KEY_GENERATION' | 'BOOTH';

/**
 * 蓄意篡改诊断证据。与普通物理坏帧的 CorruptSpanDiagnostic 完全分离：
 * 只有外层帧结构与双层 CRC 均通过、但认证/序列完整性被破坏时才生成。
 */
export interface TamperEvent {
  readonly eventId: number;
  readonly boothId: string;
  readonly keySlotId: number | null;
  readonly keyGeneration: number | null;
  readonly authBatchId: number | null;
  readonly authSeq: number | null;
  readonly scope: TamperScopeKind;
  readonly blockedFromAuthSeq: number | null;
  readonly code: DecodeErrorCode;
  readonly message: string;
  readonly frameStartOffset: number;
  readonly frameEndOffset: number;
  readonly rawSha256: string;
  readonly hexPreview: string;
  readonly sequenceContext: string;
  readonly detectedAtOrder: number;
}

export interface QuarantinedFrameEvidence {
  readonly eventId: number;
  readonly boothId: string;
  readonly keySlotId: number | null;
  readonly keyGeneration: number | null;
  readonly authBatchId: number | null;
  readonly authSeq: number | null;
  readonly startOffset: number;
  readonly endOffset: number;
  readonly rawSha256: string;
  readonly reasonCode: DecodeErrorCode;
  readonly classification: 'QUARANTINED_TAMPER';
}

export interface TamperRegistration {
  readonly boothId: string;
  readonly keySlotId: number | null;
  readonly keyGeneration: number | null;
  readonly authBatchId: number | null;
  readonly authSeq: number | null;
  readonly scope: TamperScopeKind;
  readonly blockedFromAuthSeq: number | null;
  readonly code: DecodeErrorCode;
  readonly message: string;
  readonly frameStartOffset: number;
  readonly frameEndOffset: number;
  readonly sequenceContext?: string;
  readonly source: Uint8Array;
}

export interface QuarantineSnapshot {
  readonly events: readonly TamperEvent[];
  readonly quarantinedFrames: readonly QuarantinedFrameEvidence[];
  readonly blockedScopes: readonly {
    readonly boothId: string;
    readonly keySlotId: number | null;
    readonly keyGeneration: number | null;
    readonly blockedFromAuthSeq: number | null;
    readonly scope: TamperScopeKind;
    readonly eventId: number;
  }[];
}

interface ScopedBlock {
  readonly boothId: string;
  readonly keySlotId: number | null;
  readonly keyGeneration: number | null;
  readonly blockedFromAuthSeq: number | null;
  readonly scope: TamperScopeKind;
  readonly eventId: number;
}

export interface QuarantineCheckInput {
  readonly boothId: string;
  readonly keySlotId: number | null;
  readonly keyGeneration: number | null;
  readonly authSeq: number | null;
}

export interface QuarantineVerdict {
  readonly blocked: boolean;
  readonly eventId: number | null;
  readonly reasonCode: DecodeErrorCode;
  readonly boothWide: boolean;
}

/**
 * 按“服务台 + 密钥代次”维度的故障域隔离封锁表。
 *
 * 封锁从违规认证序号起生效：同一代次中序号更小、且位于旧密钥退役截止序号之前的
 * 历史合规帧仍可正常验签结算；其他服务台不受牵连。
 */
export class TamperQuarantine {
  private readonly blocks: ScopedBlock[] = [];
  private readonly events: TamperEvent[] = [];
  private readonly quarantined: QuarantinedFrameEvidence[] = [];
  private nextEventId = 1;

  private static matches(block: ScopedBlock, input: QuarantineCheckInput): boolean {
    if (block.boothId !== input.boothId) return false;
    if (block.scope === 'BOOTH') {
      return block.blockedFromAuthSeq === null || input.authSeq === null || input.authSeq >= block.blockedFromAuthSeq;
    }
    // 篡改影响范围是“服务台 + 密钥代次”：同代次在途/后续帧全部冻结，
    // 但更早代次（历史退役密钥）与同台新代次不受牵连。
    if (block.keyGeneration !== null && block.keyGeneration !== input.keyGeneration) return false;
    if (block.blockedFromAuthSeq === null) return true;
    if (input.authSeq === null) return true;
    return input.authSeq >= block.blockedFromAuthSeq;
  }

  public check(input: QuarantineCheckInput): QuarantineVerdict {
    let matched: ScopedBlock | null = null;
    for (const block of this.blocks) {
      if (!TamperQuarantine.matches(block, input)) continue;
      if (!matched || (block.scope === 'BOOTH' && matched.scope !== 'BOOTH')) matched = block;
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

  public hasBoothWideBlock(boothId: string): boolean {
    return this.blocks.some((block) => block.scope === 'BOOTH' && block.boothId === boothId);
  }

  /** 旧密钥退役截止序号之前的合规历史帧可豁免仅由跨台/未知槽触发的服务台级封锁。 */
  public allowsHistoricalRetiredFrame(
    input: QuarantineCheckInput & { readonly trustLevel?: FrameTrustLevel },
  ): boolean {
    if (!this.hasBoothWideBlock(input.boothId)) return false;
    // 只有“验签通过且由已退役旧密钥签发”的历史帧才享豁免；
    // 在役硬件密钥帧不能借服务台级封锁的空档继续入账。
    if (input.trustLevel !== undefined && input.trustLevel !== 'RETIRED_KEY_HMAC_VERIFIED') return false;
    // 若该帧同时命中更精确的代次封锁，则仍需冻结。
    return !this.blocks.some(
      (block) => block.scope === 'KEY_GENERATION'
        && block.boothId === input.boothId
        && block.keyGeneration === input.keyGeneration
        && TamperQuarantine.matches(block, input),
    );
  }

  public registerTamper(input: TamperRegistration): TamperEvent {
    const event: TamperEvent = {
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
      rawSha256: sha256Hex(input.source, input.frameStartOffset, input.frameEndOffset),
      hexPreview: hexSlicePreview(input.source, input.frameStartOffset, input.frameEndOffset, 32),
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

  public recordQuarantinedFrame(
    eventId: number,
    source: Uint8Array,
    offset: { readonly start: number; readonly end: number },
    reference: Pick<FrameAuthReference, 'boothId' | 'keySlotId' | 'keyGeneration' | 'authBatchId' | 'authSeq'> | null,
    reasonCode: DecodeErrorCode = 'AUTH_QUARANTINE_ACTIVE',
  ): QuarantinedFrameEvidence {
    const evidence: QuarantinedFrameEvidence = {
      eventId,
      boothId: reference?.boothId ?? 'UNKNOWN',
      keySlotId: reference?.keySlotId ?? null,
      keyGeneration: reference?.keyGeneration ?? null,
      authBatchId: reference?.authBatchId ?? null,
      authSeq: reference?.authSeq ?? null,
      startOffset: offset.start,
      endOffset: offset.end,
      rawSha256: sha256Hex(source, offset.start, offset.end),
      reasonCode,
      classification: 'QUARANTINED_TAMPER',
    };
    this.quarantined.push(evidence);
    return evidence;
  }

  public getEvents(): readonly TamperEvent[] {
    return [...this.events];
  }

  public getQuarantinedFrames(): readonly QuarantinedFrameEvidence[] {
    return [...this.quarantined];
  }

  public snapshot(): QuarantineSnapshot {
    return {
      events: [...this.events],
      quarantinedFrames: [...this.quarantined],
      blockedScopes: this.blocks.map((block) => ({ ...block })),
    };
  }
}

/**
 * 判断“旧密钥退役截止序号之前的合规历史帧”是否应豁免污染服务台封锁。
 * 该豁免仅适用于验签通过、密钥槽状态为 RETIRED 且序号不超过退役截止的帧。
 */
export function isHistoricalRetiredFrame(
  trustLevel: FrameTrustLevel,
  reference: FrameAuthReference | null,
  retiredAtSeq: number | null,
): boolean {
  if (trustLevel !== 'RETIRED_KEY_HMAC_VERIFIED' || !reference || retiredAtSeq === null) return false;
  return reference.authSeq <= retiredAtSeq;
}

export function assertQuarantineConfigured(quarantine: TamperQuarantine | undefined): TamperQuarantine {
  if (!quarantine) throw new WireCodecError('AUTH_POLICY_REJECTED', '未配置篡改封锁表');
  return quarantine;
}
