# StubVault Wire

StubVault Wire 是一套面向社区广场、商业街区与影院“第二观赛现场”离线服务台的二进制票根归档编解码、损坏重同步恢复与核销证据对账引擎。各现场临时服务台在离线状态下将票根登记（`ISSUE_STUB`）、联动商户权益核销（`REDEEM_PERK`）、备注订正（`AMEND_NOTE`）与批次封口（`CHECKPOINT_SEAL`）写入紧凑的 `SVAR` 二进制容器及 `STBF` v1/v2 同步帧流。赛后集中汇入各服务台导出的字节流时，引擎可在严格内存与膨胀比预算下抵御截断流、伪造超长帧头、内层比特流越界回引与脏字节干扰，完成前瞻重同步恢复、离线格式升级与保留原始字节证据的冲突核对。

仓库内所有二进制协议规范与 `fixtures/` 目录下的演练样本均为本地虚构合成数据，不依赖任何外部网络接口或在线服务。

## 目录与模块职责

- `src/protocol/constants.ts`：定义 `SVAR` 容器与 `STBF` v1/v2/v3 帧二进制常量、认证尾段布局、信任等级、错误分类码、解码资源预算（`DecodeBudget`）以及票根业务字段约束。
- `src/protocol/checksum.ts`：提供表驱动 `CRC16-CCITT`（帧头快速同步校验）、`CRC32C`（压缩帧体完整性校验）、`SHA-256` 原始切片摘要及跨版本规范逻辑摘要计算。
- `src/protocol/bitstream.ts`：实现位级读写游标、位宽受限的最小编码变长整数，以及带窗口边界与膨胀比硬门禁的滑动窗口 LZ-RLE 压缩与防御性解压。
- `src/auth/keyring.ts`：离线轮换对称密钥环。每个密钥槽绑定所属服务台、密钥代次、生效起始序号与退役截止序号，解析时严格区分未知槽、跨台、未生效、代次不符与越过退役截止。
- `src/auth/hmac.ts`：帧级 HMAC-SHA256 认证尾段编解码。标签覆盖帧头 + 帧体 + 尾段元数据的完整连续字节；标签比对走常量时间比较，不因前缀匹配长短产生时序短路。
- `src/auth/quarantine.ts`：按“服务台 + 密钥代次”维度的故障域封锁表，记录完整篡改诊断证据与冻结隔离帧，并保留旧密钥退役截止前的历史豁免。
- `src/wire/frameCodec.ts`：负责 `SVAR` 16 字节容器头与 `STBF` 24 字节帧头编解码、前置内存预算拦截、v1 位图紧凑载荷、v2 单层标量 TLV 扩展段解析，以及 v3 认证尾段的解析与验签。
- `src/wire/resyncScanner.ts`：对损坏或夹杂伪造 `STBF` 魔数的畸形字节流执行有界前瞻重同步扫描。普通物理坏帧（魔数损毁、截断、CRC16/CRC32C 失败）继续跳过并恢复后续记录；一旦出现外层结构与双层 CRC 全部通过但 HMAC 验签失败、引用未知/跨台密钥槽、越过退役截止签发或破坏同台认证序号连续性的迹象，立即将受影响密钥代次转入篡改封锁，冻结同台在途与后续记录，且不牵连其他服务台的合规数据。
- `src/wire/upgrader.ts`：将历史 `STBF` v1 或混合版本归档无损升级为统一 v2 压缩容器，逐帧核验升级前后规范逻辑摘要一致性，并输出损坏旁路清单。`upgradeArchiveToV2` 可指定迁移目标密钥槽，对验签通过的退役旧密钥帧与显式准入的历史未签名 v1 帧升级重签，并在受签名保护的溯源 TLV 中如实固化每帧最初的验签信任等级。
- `src/reconcile/evidenceLedger.ts`：维护多服务台票根生命周期与核销结算台账，区分完全相同字节重放（`EXACT_WIRE_DUP`）、跨版本重编码等价重复（`CROSS_VERSION_EQUIV_DUP`）与篡改冲突（`CONFLICTING_PAYLOAD_DUP`），完整保留每帧原始字节偏移、哈希证据链与帧级认证状态/信任等级，并按服务台输出故障域隔离对账摘要。
- `src/adversarial/fuzzCampaign.ts`：基于确定性伪随机种子构造超长帧头炸弹、零偏移与越界回引、伪魔数拼接和篡改重放字节流，回归核验内存预算与尾随哨兵帧恢复能力。
- `src/adversarial/authenticatedCampaign.ts`：在启用认证的多服务台交错归档流上，以固定种子回归“合法 CRC 伪造 MAC”“越界退役密钥签发”“同台抽帧”“随机物理位翻转”“超长帧头诱饵”五类向量，核验零未捕获异常、单帧内存预算、未受污染服务台哨兵帧 100% 恢复与总耗时上限。
- `src/cli/main.ts`：提供离线归档校验、诊断检查、格式升级、确定性对抗回归与认证对抗回归的终端入口。

## 认证模式快速上手

```ts
import { OfflineKeyRing, encodeArchive, scanArchiveStream, upgradeArchiveToV2 } from 'stubvault-wire';

const keyRing = OfflineKeyRing.fromDefinitions([
  { slotId: 1, boothId: 'BOOTH-PLAZA-E1', keyGeneration: 2, effectiveFromSeq: 1, retiredAtSeq: null, secret: secret32 },
  { slotId: 4, boothId: 'BOOTH-PLAZA-E1', keyGeneration: 1, effectiveFromSeq: 1, retiredAtSeq: 100, secret: oldSecret32 },
]);

// 现场签发：认证帧写入 STBF v3 帧体 + HMAC 尾段。
const signed = encodeArchive(records, {
  containerVersion: 2,
  auth: { keyRing, keySlotId: 1, authBatchId: 7, authSeq: 1 },
});

// 集中汇入：混入密钥环后，物理坏帧与蓄意伪造被分级处理。
const scan = scanArchiveStream(signed, { auth: { keyRing, requireAuthentication: true } });
scan.tamperEvents;      // 蓄意篡改诊断证据（与 corruptSpans 严格分离）
scan.quarantinedFrames; // 被封锁代次冻结隔离的在途/后续记录

// 历史迁移：退役旧密钥帧与显式准入的未签名 v1 帧重签至新槽，并固化原始信任等级。
const upgraded = upgradeArchiveToV2(legacyBytes, {
  auth: { keyRing },
  migration: { keyRing, keySlotId: 2, admitUnsignedV1Frames: true },
});
```

未指定 `auth` 策略时，扫描器与升级器保持原有的未签名 v1/v2 归档行为完全不变。

## 构建、测试与运行方式

编译 TypeScript 生产代码：

```bash
npm run build
```

执行完整单元测试与对抗字节流回归测试：

```bash
npm test
```

使用本地合成演练夹具运行端到端损坏恢复、v1 至 v2 格式升级、重复与篡改对账及确定性回归验证：

```bash
node dist/cli/main.js fixture-verify --fixture fixtures/community-evening-spool.json
```

其他常用离线命令示例：

```bash
node dist/cli/main.js inspect --input archive.svar
node dist/cli/main.js upgrade --input legacy-v1.svar --output upgraded-v2.svar
node dist/cli/main.js fuzz-check --seed 20261210 --iterations 60
node dist/cli/main.js fuzz-auth-check --seed 20261210 --iterations 90
```
