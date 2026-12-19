import { distributedDeviceManager, abilityConnectionManager } from '@kit.DistributedServiceKit';
import { abilityAccessCtrl, common, Permissions } from '@kit.AbilityKit';

export interface DistributedPeer {
  deviceName: string;
  networkId: string;
}

export interface DistributedPermission {
  granted: boolean;
  message: string;
}

export interface ChannelOpenResult {
  ok: boolean;
  sessionId: number;
  connected: boolean;
  message: string;
}

/**
 * 鸿蒙原生分布式能力适配层（非替代 TSG 协议）。
 *
 * - 设备发现/可信组网：Distributed Service Kit 的 distributedDeviceManager，
 *   依赖 ohos.permission.DISTRIBUTED_DATASYNC（user_grant，需用户弹窗授权）。
 * - 点对点会话：abilityConnectionManager（API 18+，依赖分布式软总线）。
 *   三方应用仅能通过 sendMessage 发送文本，因此这里只承载非敏感节点摘要，
 *   绝不发送 tsgcol_ 令牌、完整配置或签名私钥。
 * - 所有返回值都来自系统接口的真实结果；失败时显式返回原因，不伪造在线设备。
 */
export class OhosDistributed {
  static readonly BUNDLE_NAME: string = 'io.tarssecureguard.harmony';
  static readonly ABILITY_NAME: string = 'EntryAbility';
  static readonly MODULE_NAME: string = 'entry';
  static readonly SERVICE_NAME: string = 'tsg.collab.channel';
  static readonly PERMISSION: Permissions = 'ohos.permission.DISTRIBUTED_DATASYNC';
  static readonly MAX_MESSAGE_CHARS: number = 2048;
  private static manager: distributedDeviceManager.DeviceManager | null = null;

  static async requestPermission(ctx: common.UIAbilityContext): Promise<DistributedPermission> {
    try {
      const at = abilityAccessCtrl.createAtManager();
      const perms: Permissions[] = [OhosDistributed.PERMISSION];
      const result = await at.requestPermissionsFromUser(ctx, perms);
      const granted = result.authResults.length > 0 && result.authResults[0] === 0;
      if (granted) {
        return { granted: true, message: '已获得分布式数据同步授权' };
      }
      return { granted: false, message: '未授权分布式数据同步（DISTRIBUTED_DATASYNC），无法读取可信组网设备' };
    } catch (e) {
      return { granted: false, message: '申请分布式权限失败：' + (e as Error).message };
    }
  }

  private static managerInstance(): distributedDeviceManager.DeviceManager {
    if (OhosDistributed.manager === null) {
      const created = distributedDeviceManager.createDeviceManager(OhosDistributed.BUNDLE_NAME);
      OhosDistributed.manager = created;
      return created;
    }
    return OhosDistributed.manager;
  }

  /** 读取系统 Trusted/Online 设备列表；失败时返回空列表，由调用方结合 note 说明真实错误。 */
  static listTrustedPeers(): DistributedPeer[] {
    const out: DistributedPeer[] = [];
    try {
      const dm = OhosDistributed.managerInstance();
      const list = dm.getAvailableDeviceListSync();
      for (let i = 0; i < list.length; i++) {
        const info = list[i];
        out.push({ deviceName: info.deviceName, networkId: info.networkId });
      }
    } catch (e) {
      return [];
    }
    return out;
  }

  static describeCapability(): string {
    const collab = canIUse('SystemCapability.DistributedSched.AppCollaboration');
    return collab ? '系统支持应用多端协同（API 18+ 能力可用）' : '当前设备不支持应用多端协同，仅使用设备列表与 TSG 网关通道';
  }

  static channelSupported(): boolean {
    return canIUse('SystemCapability.DistributedSched.AppCollaboration');
  }
}

/**
 * 跨设备协同会话（softbus 文本通道）的最小封装。
 * 对端需要同样创建会话并 acceptConnect；当前 M0 仅作为可选控制面通道，
 * 任务派发/结果仍以 TSG 网关 /api/collab/client/* 为唯一事实源。
 */
export class SoftBusChannel {
  private sessionId: number = -1;
  private connected: boolean = false;

  getSessionId(): number {
    return this.sessionId;
  }

  isConnected(): boolean {
    return this.connected;
  }

  async open(ctx: common.UIAbilityContext, peer: DistributedPeer): Promise<ChannelOpenResult> {
    if (!OhosDistributed.channelSupported()) {
      return { ok: false, sessionId: -1, connected: false, message: '当前设备系统不支持 abilityConnectionManager' };
    }
    if (this.sessionId > 100) {
      this.close();
    }
    try {
      const peerInfo: abilityConnectionManager.PeerInfo = {
        deviceId: peer.networkId,
        bundleName: OhosDistributed.BUNDLE_NAME,
        moduleName: OhosDistributed.MODULE_NAME,
        abilityName: OhosDistributed.ABILITY_NAME
      };
      const params: Record<string, string> = {
        'protocol': 'tsg-control/1'
      };
      const options: abilityConnectionManager.ConnectOptions = {
        needSendData: true,
        startOptions: abilityConnectionManager.StartOptionParams.START_IN_FOREGROUND,
        parameters: params
      };
      const id = abilityConnectionManager.createAbilityConnectionSession(
        OhosDistributed.SERVICE_NAME, ctx, peerInfo, options);
      this.sessionId = id;
      const result = await abilityConnectionManager.connect(id);
      this.connected = !!result.isConnected;
      if (!this.connected) {
        this.close();
        return { ok: false, sessionId: -1, connected: false, message: '软总线会话连接未建立（已清理会话）' };
      }
      return {
        ok: true,
        sessionId: id,
        connected: true,
        message: '软总线会话已连接'
      };
    } catch (e) {
      this.close();
      return { ok: false, sessionId: -1, connected: false, message: '建立软总线会话失败：' + (e as Error).message };
    }
  }

  /** 仅发送非敏感控制文本（≤2048 字符）；不得传令牌或私钥。 */
  async sendText(text: string): Promise<string> {
    if (!this.connected || this.sessionId <= 100) {
      return '会话尚未连接';
    }
    if (text.length === 0 || text.length > OhosDistributed.MAX_MESSAGE_CHARS) {
      return '消息长度需在 1–' + OhosDistributed.MAX_MESSAGE_CHARS + ' 字符之间';
    }
    if (text.includes('tsgcol_')) {
      return '拒绝发送：检测到客户端令牌，软总线只允许非敏感控制消息';
    }
    try {
      await abilityConnectionManager.sendMessage(this.sessionId, text);
      return '';
    } catch (e) {
      return '发送失败：' + (e as Error).message;
    }
  }

  close(): void {
    if (this.sessionId > 100) {
      const id = this.sessionId;
      try {
        abilityConnectionManager.disconnect(id);
      } catch (e) {
        // 断连失败不影响本地状态清理；真实错误由下次 open 重建会话处理
      }
      try {
        abilityConnectionManager.destroyAbilityConnectionSession(id);
      } catch (e) {
        // 会话可能已由系统回收，销毁失败不阻塞本地状态复位
      }
    }
    this.sessionId = -1;
    this.connected = false;
  }
}