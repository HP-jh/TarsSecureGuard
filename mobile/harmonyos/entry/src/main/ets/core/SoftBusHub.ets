import { abilityConnectionManager } from '@kit.DistributedServiceKit';
import { common } from '@kit.AbilityKit';
import {
  ChannelOpenResult,
  DistributedPeer,
  OhosDistributed,
  SoftBusChannel
} from './OhosDistributed';

/**
 * 鸿蒙分布式软总线控制面中心。
 *
 * 负责两件事：
 * 1) 发起端：复用 SoftBusChannel 创建会话、发送非敏感控制文本；
 * 2) 接收端：配合 EntryAbility.onCollaborate 接受系统拉起的新会话，
 *    监听 connect/disconnect/receiveMessage 并写入 AppStorage 供 UI 观察。
 *
 * 安全边界：文本通道只承载控制面消息（≤2048 字符），拒绝包含 tsgcol_ 令牌或私钥片段的
 * 内容；任务派发、回执与签名卡信任仍只走 TSG 网关 /api/collab/client/*。
 */
export class SoftBusHub {
  static readonly LOG_KEY: string = 'tsg_softbus_logs';
  static readonly CONNECTED_KEY: string = 'tsg_softbus_connected';
  static readonly SESSION_KEY: string = 'tsg_softbus_session';
  static readonly MAX_LOG_LINES: number = 30;

  private static source: SoftBusChannel | null = null;
  private static registered: number[] = [];

  static ensureStorage(): void {
    try {
      if (AppStorage.get<string[]>(SoftBusHub.LOG_KEY) === undefined) {
        AppStorage.setOrCreate<string[]>(SoftBusHub.LOG_KEY, []);
      }
      if (AppStorage.get<boolean>(SoftBusHub.CONNECTED_KEY) === undefined) {
        AppStorage.setOrCreate<boolean>(SoftBusHub.CONNECTED_KEY, false);
      }
      if (AppStorage.get<number>(SoftBusHub.SESSION_KEY) === undefined) {
        AppStorage.setOrCreate<number>(SoftBusHub.SESSION_KEY, -1);
      }
    } catch (e) {
      // UI 上下文外调用时忽略 AppStorage 初始化失败
    }
  }

  private static maskSensitive(text: string): string {
    return text.replace(/tsgcol_[A-Za-z0-9_-]+/g, 'tsgcol_***');
  }

  static appendLog(line: string): void {
    SoftBusHub.ensureStorage();
    try {
      const current = AppStorage.get<string[]>(SoftBusHub.LOG_KEY);
      const now = new Date().toTimeString().substring(0, 8);
      const entry = '[' + now + '] ' + SoftBusHub.maskSensitive(line);
      const next: string[] = [entry];
      if (current !== undefined) {
        for (let i = 0; i < current.length && next.length < SoftBusHub.MAX_LOG_LINES; i++) {
          next.push(current[i]);
        }
      }
      AppStorage.setOrCreate<string[]>(SoftBusHub.LOG_KEY, next);
    } catch (e) {
      // 日志仅用于 UI 可观测性，不影响会话主流程
    }
  }

  private static setSession(sessionId: number, connected: boolean): void {
    SoftBusHub.ensureStorage();
    try {
      AppStorage.setOrCreate<number>(SoftBusHub.SESSION_KEY, connected ? sessionId : -1);
      AppStorage.setOrCreate<boolean>(SoftBusHub.CONNECTED_KEY, connected);
    } catch (e) {
      // 同上
    }
  }

  static validateMessage(text: string): string {
    if (text.length === 0 || text.length > OhosDistributed.MAX_MESSAGE_CHARS) {
      return '消息长度需在 1–' + OhosDistributed.MAX_MESSAGE_CHARS + ' 字符之间';
    }
    const lower = text.toLowerCase();
    if (lower.includes('tsgcol_') || lower.includes('begin private key')) {
      return '拒绝：软总线控制消息不得包含客户端令牌或私钥片段';
    }
    return '';
  }

  private static registerSessionEvents(sessionId: number): void {
    if (sessionId <= 100 || SoftBusHub.registered.includes(sessionId)) {
      return;
    }
    SoftBusHub.registered.push(sessionId);
    try {
      abilityConnectionManager.on('connect', sessionId, () => {
        SoftBusHub.setSession(sessionId, true);
        SoftBusHub.appendLog('软总线会话已连接 #' + sessionId);
      });
      abilityConnectionManager.on('disconnect', sessionId, () => {
        SoftBusHub.removeSession(sessionId);
        SoftBusHub.appendLog('软总线会话已断开 #' + sessionId);
      });
      abilityConnectionManager.on('receiveMessage', sessionId,
        (info: abilityConnectionManager.EventCallbackInfo) => {
          const msg: string = info && info.msg ? info.msg : '';
          SoftBusHub.handleIncoming(sessionId, msg);
        });
    } catch (e) {
      SoftBusHub.appendLog('注册会话事件失败 #' + sessionId + '：' + (e as Error).message);
    }
  }

  private static removeSession(sessionId: number): void {
    const next: number[] = [];
    for (let i = 0; i < SoftBusHub.registered.length; i++) {
      if (SoftBusHub.registered[i] !== sessionId) {
        next.push(SoftBusHub.registered[i]);
      }
    }
    SoftBusHub.registered = next;
    try {
      abilityConnectionManager.off('connect', sessionId);
      abilityConnectionManager.off('disconnect', sessionId);
      abilityConnectionManager.off('receiveMessage', sessionId);
      abilityConnectionManager.destroyAbilityConnectionSession(sessionId);
    } catch (e) {
      // 会话级监听可能已随系统回收自动释放；重复销毁错误忽略
    }
    const active = AppStorage.get<number>(SoftBusHub.SESSION_KEY);
    if (active === sessionId) {
      SoftBusHub.setSession(sessionId, false);
    }
  }

  static handleIncoming(sessionId: number, raw: string): void {
    if (raw.length === 0) {
      return;
    }
    if (raw.length > OhosDistributed.MAX_MESSAGE_CHARS) {
      SoftBusHub.appendLog('已丢弃 #' + sessionId + ' 的超长消息（' + raw.length + ' 字符）');
      return;
    }
    const lower = raw.toLowerCase();
    if (lower.includes('tsgcol_') || lower.includes('begin private key')) {
      SoftBusHub.appendLog('已拒绝 #' + sessionId + ' 的敏感消息：包含客户端令牌或私钥片段（未记录正文）');
      return;
    }
    const preview = raw.length > 160 ? raw.substring(0, 160) + '…' : raw;
    SoftBusHub.appendLog('收到 #' + sessionId + '：' + preview);
  }

  /**
   * 接收端入口：EntryAbility.onCollaborate 把系统给的协同参数传入，
   * 创建会话、注册监听并调用 acceptConnect。返回是否已发起接收流程。
   */
  static handleCollaborate(ctx: common.UIAbilityContext, wantParam: Record<string, Object>): boolean {
    SoftBusHub.ensureStorage();
    try {
      if (!OhosDistributed.channelSupported()) {
        SoftBusHub.appendLog('当前设备不支持应用多端协同，忽略 onCollaborate');
        return false;
      }
      const collabParam = wantParam['ohos.extra.param.key.supportCollaborateIndex'] as Record<string, Object>;
      if (collabParam == undefined) {
        SoftBusHub.appendLog('协同拉起缺少 ohos.extra.param.key.supportCollaborateIndex');
        return false;
      }
      const peerInfo = collabParam['PeerInfo'] as abilityConnectionManager.PeerInfo;
      if (peerInfo == undefined) {
        SoftBusHub.appendLog('协同拉起缺少 PeerInfo');
        return false;
      }
      const options = collabParam['ConnectOption'] as abilityConnectionManager.ConnectOptions;
      if (options == undefined) {
        SoftBusHub.appendLog('协同拉起缺少 ConnectOption');
        return false;
      }
      const sessionId = abilityConnectionManager.createAbilityConnectionSession(
        OhosDistributed.SERVICE_NAME, ctx, peerInfo, options);
      SoftBusHub.registerSessionEvents(sessionId);
      SoftBusHub.setSession(sessionId, false);
      const collabToken = collabParam['ohos.dms.collabToken'] as string;
      abilityConnectionManager.acceptConnect(sessionId, collabToken).then(() => {
        SoftBusHub.setSession(sessionId, true);
        SoftBusHub.appendLog('已接受软总线会话 #' + sessionId);
      }).catch((e: Error) => {
        SoftBusHub.appendLog('接受软总线会话失败 #' + sessionId + '：' + (e.message ? e.message : '未知错误'));
        SoftBusHub.removeSession(sessionId);
      });
      SoftBusHub.appendLog('收到系统协同拉起，已创建接收会话 #' + sessionId);
      return true;
    } catch (e) {
      SoftBusHub.appendLog('处理协同拉起失败：' + (e as Error).message);
      return false;
    }
  }

  static async openSource(ctx: common.UIAbilityContext, peer: DistributedPeer): Promise<ChannelOpenResult> {
    SoftBusHub.ensureStorage();
    try {
      if (SoftBusHub.source === null) {
        SoftBusHub.source = new SoftBusChannel();
      }
      const result = await SoftBusHub.source.open(ctx, peer);
      if (!result.ok) {
        SoftBusHub.appendLog('连接 ' + peer.deviceName + ' 失败：' + result.message);
        return result;
      }
      SoftBusHub.registerSessionEvents(result.sessionId);
      SoftBusHub.setSession(result.sessionId, true);
      SoftBusHub.appendLog('已连接 ' + peer.deviceName + ' · 会话 #' + result.sessionId);
      return result;
    } catch (e) {
      const message = '建立软总线会话失败：' + (e as Error).message;
      SoftBusHub.appendLog(message);
      return { ok: false, sessionId: -1, connected: false, message: message };
    }
  }

  static async sendText(text: string): Promise<string> {
    if (SoftBusHub.source === null || !SoftBusHub.source.isConnected()) {
      return '尚未建立软总线会话';
    }
    const invalid = SoftBusHub.validateMessage(text);
    if (invalid.length > 0) {
      return invalid;
    }
    const error = await SoftBusHub.source.sendText(text);
    if (error.length === 0) {
      SoftBusHub.appendLog('已发送控制文本：' + (text.length > 160 ? text.substring(0, 160) + '…' : text));
    }
    return error;
  }

  static closeSource(): void {
    const sessionId = SoftBusHub.source !== null ? SoftBusHub.source.getSessionId() : -1;
    if (SoftBusHub.source !== null) {
      SoftBusHub.source.close();
    }
    if (sessionId > 100) {
      SoftBusHub.removeSession(sessionId);
      SoftBusHub.appendLog('已主动断开软总线会话 #' + sessionId);
    }
    SoftBusHub.setSession(-1, false);
  }
}