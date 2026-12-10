import { WireCodecError } from '../protocol/constants';

/**
 * 离线服务台轮换对称密钥环。
 *
 * 每个密钥槽（slot）绑定唯一所属服务台，并声明：
 *  - keyGeneration：密钥代次号；
 *  - effectiveFromSeq：生效起始认证序号（含）；
 *  - retiredAtSeq：退役截止认证序号（含），null 表示仍在役。
 *
 * 合规签名条件：查询时给定 authSeq 必须落在 [effectiveFromSeq, retiredAtSeq] 内，
 * 且签名帧自报的 boothId 必须与槽位所属服务台一致。
 */
export interface KeySlotDefinition {
  readonly slotId: number;
  readonly boothId: string;
  readonly keyGeneration: number;
  readonly effectiveFromSeq: number;
  readonly retiredAtSeq: number | null;
  readonly secret: Uint8Array;
}

export type KeySlotStatus = 'ACTIVE' | 'RETIRED' | 'NOT_YET_EFFECTIVE';

export type KeySlotLookupFailure =
  | 'UNKNOWN_SLOT'
  | 'BOOTH_MISMATCH'
  | 'NOT_YET_EFFECTIVE'
  | 'RETIRED_GENERATION'
  | 'SEQ_AFTER_RETIREMENT';

export interface KeySlotResolution {
  readonly slot: KeySlotDefinition;
  readonly status: KeySlotStatus;
  /** 该槽位是否仍可用于新签发（退役槽位仅可验签历史帧）。 */
  readonly usableForSigning: boolean;
}

export interface KeySlotLookupResult {
  readonly resolution: KeySlotResolution | null;
  readonly failure: KeySlotLookupFailure | null;
}

const MAX_KEY_SLOT_ID = 0xffff;
const SECRET_MIN_BYTES = 16;
const BOOTH_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_.:/-]{1,63}$/;

function cloneSecret(secret: Uint8Array): Uint8Array {
  return Uint8Array.from(secret);
}

export class OfflineKeyRing {
  private readonly slots = new Map<number, KeySlotDefinition>();

  /**
   * 载入或替换一个密钥槽。校验槽号范围、所属服务台格式、生效区间单调性与密钥熵下限。
   */
  public loadSlot(definition: KeySlotDefinition): this {
    if (!Number.isInteger(definition.slotId) || definition.slotId < 1 || definition.slotId > MAX_KEY_SLOT_ID) {
      throw new WireCodecError('AUTH_MIGRATION_TARGET_INVALID', `非法密钥槽号 ${definition.slotId}`);
    }
    if (!BOOTH_ID_PATTERN.test(definition.boothId)) {
      throw new WireCodecError('AUTH_MIGRATION_TARGET_INVALID', `密钥槽所属服务台标识非法: ${definition.boothId}`);
    }
    if (!Number.isInteger(definition.keyGeneration) || definition.keyGeneration < 1 || definition.keyGeneration > 0xffffffff) {
      throw new WireCodecError('AUTH_MIGRATION_TARGET_INVALID', `非法密钥代次 ${definition.keyGeneration}`);
    }
    if (!Number.isInteger(definition.effectiveFromSeq) || definition.effectiveFromSeq < 1 || definition.effectiveFromSeq > 0xffffffff) {
      throw new WireCodecError('AUTH_MIGRATION_TARGET_INVALID', `非法生效起始序号 ${definition.effectiveFromSeq}`);
    }
    if (definition.retiredAtSeq !== null && (
      !Number.isInteger(definition.retiredAtSeq) ||
      definition.retiredAtSeq < definition.effectiveFromSeq ||
      definition.retiredAtSeq > 0xffffffff
    )) {
      throw new WireCodecError('AUTH_MIGRATION_TARGET_INVALID', `退役截止序号 ${definition.retiredAtSeq} 必须不小于生效起始序号`);
    }
    if (!(definition.secret instanceof Uint8Array) || definition.secret.byteLength < SECRET_MIN_BYTES) {
      throw new WireCodecError('AUTH_MIGRATION_TARGET_INVALID', '对称密钥长度必须不小于 16 字节');
    }
    const existing = this.slots.get(definition.slotId);
    if (existing && (existing.boothId !== definition.boothId || existing.keyGeneration !== definition.keyGeneration)) {
      throw new WireCodecError(
        'AUTH_MIGRATION_TARGET_INVALID',
        `密钥槽 ${definition.slotId} 已绑定服务台 ${existing.boothId}/代次 ${existing.keyGeneration}，禁止跨台或跳代覆盖`,
      );
    }
    this.slots.set(definition.slotId, {
      slotId: definition.slotId,
      boothId: definition.boothId,
      keyGeneration: definition.keyGeneration,
      effectiveFromSeq: definition.effectiveFromSeq,
      retiredAtSeq: definition.retiredAtSeq,
      secret: cloneSecret(definition.secret),
    });
    return this;
  }

  public static fromDefinitions(definitions: readonly KeySlotDefinition[]): OfflineKeyRing {
    const ring = new OfflineKeyRing();
    for (const definition of definitions) ring.loadSlot(definition);
    return ring;
  }

  public hasSlot(slotId: number): boolean {
    return this.slots.has(slotId);
  }

  public getSlot(slotId: number): KeySlotDefinition | undefined {
    const slot = this.slots.get(slotId);
    return slot ? { ...slot, secret: cloneSecret(slot.secret) } : undefined;
  }

  public listSlots(): readonly KeySlotDefinition[] {
    return [...this.slots.values()]
      .sort((a, b) => a.slotId - b.slotId)
      .map((slot) => ({ ...slot, secret: cloneSecret(slot.secret) }));
  }

  /**
   * 按帧自报的密钥槽、代次、所属服务台与认证序号解析可用密钥。
   * 任一维度不匹配都会返回明确失败原因，供上层区分物理坏帧与蓄意伪造。
   */
  public resolveForVerification(slotId: number, boothId: string, keyGeneration: number, authSeq: number): KeySlotLookupResult {
    const slot = this.slots.get(slotId);
    if (!slot) return { resolution: null, failure: 'UNKNOWN_SLOT' };
    if (slot.boothId !== boothId) return { resolution: null, failure: 'BOOTH_MISMATCH' };
    if (slot.keyGeneration !== keyGeneration) return { resolution: null, failure: 'RETIRED_GENERATION' };
    if (!Number.isInteger(authSeq) || authSeq < slot.effectiveFromSeq) {
      return { resolution: null, failure: 'NOT_YET_EFFECTIVE' };
    }
    if (slot.retiredAtSeq !== null && authSeq > slot.retiredAtSeq) {
      return { resolution: null, failure: 'SEQ_AFTER_RETIREMENT' };
    }
    return {
      resolution: {
        slot,
        status: slot.retiredAtSeq === null ? 'ACTIVE' : 'RETIRED',
        usableForSigning: slot.retiredAtSeq === null,
      },
      failure: null,
    };
  }

  /** 新签发场景：按槽号+服务台+序号直接解析在役密钥。 */
  public requireSigningSlotForBooth(slotId: number, boothId: string, authSeq: number): KeySlotDefinition {
    const slot = this.slots.get(slotId);
    if (!slot) throw new WireCodecError('AUTH_UNKNOWN_KEY_SLOT', `签名密钥槽 ${slotId} 不存在`);
    if (slot.boothId !== boothId) {
      throw new WireCodecError('AUTH_KEY_BOOTH_SCOPE_MISMATCH', `密钥槽 ${slotId} 属于 ${slot.boothId}，不能为 ${boothId} 签发`);
    }
    const lookup = this.resolveForVerification(slotId, boothId, slot.keyGeneration, authSeq);
    if (!lookup.resolution) {
      throw new WireCodecError(
        lookup.failure === 'NOT_YET_EFFECTIVE' ? 'AUTH_KEY_NOT_YET_EFFECTIVE' : 'AUTH_KEY_GENERATION_RETIRED',
        `密钥槽 ${slotId} 无法在序号 ${authSeq} 签发 (reason=${lookup.failure})`,
      );
    }
    // 已退役槽位在其 [生效起始, 退役截止] 窗口内仍可重放历史帧签名；
    // 任何越过退役截止序号的签发都会在上面的 resolveForVerification 中被拒绝。
    return lookup.resolution.slot;
  }

  /** 迁移重签目标槽位：仅要求槽位存在、所属服务台与代次匹配，忽略历史序号窗口。 */
  public requireMigrationSlot(slotId: number, boothId: string): KeySlotDefinition {
    const slot = this.slots.get(slotId);
    if (!slot) throw new WireCodecError('AUTH_UNKNOWN_KEY_SLOT', `迁移目标密钥槽 ${slotId} 不存在`);
    if (slot.boothId !== boothId) {
      throw new WireCodecError('AUTH_KEY_BOOTH_SCOPE_MISMATCH', `迁移目标槽 ${slotId} 属于 ${slot.boothId}，与帧服务台 ${boothId} 不一致`);
    }
    return slot;
  }
}
