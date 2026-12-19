import { preferences } from '@kit.ArkData';
import { common } from '@kit.AbilityKit';
import { GatewayConfig } from './TsgProtocol';

export interface PendingResult {
  taskId: string;
  status: string;
  result: string;
  error: string;
}

/**
 * 节点本地配置。
 * M0 使用应用私有 Preferences（沙箱内），不在界面/日志暴露完整令牌；
 * Asset Store Kit / HUKS 加密落盘列为 P1（需在带 DevEco 工具链的环境验证 API 后启用，当前不虚报加密）。
 */
export class SecurePrefs {
  private prefs: preferences.Preferences | null = null;

  async init(context: common.UIAbilityContext): Promise<void> {
    this.prefs = await preferences.getPreferences(context, 'tsg_harmony_prefs');
  }

  private ready(): preferences.Preferences {
    if (!this.prefs) {
      throw new Error('本地存储尚未初始化');
    }
    return this.prefs;
  }

  async loadConfig(): Promise<GatewayConfig | null> {
    const raw = String(this.ready().getSync('gateway_config', ''));
    if (raw.length === 0) {
      return null;
    }
    try {
      const cfg = JSON.parse(raw) as GatewayConfig;
      if (!cfg.baseUrl || !cfg.token) {
        return null;
      }
      if (!cfg.skills || cfg.skills.length === 0) {
        cfg.skills = ['harmony.echo'];
      }
      if (!cfg.name) {
        cfg.name = '鸿蒙设备节点';
      }
      if (!cfg.intervalSec || cfg.intervalSec < 10) {
        cfg.intervalSec = 15;
      }
      return cfg;
    } catch (e) {
      return null;
    }
  }

  async saveConfig(config: GatewayConfig): Promise<void> {
    this.ready().putSync('gateway_config', JSON.stringify(config));
    await this.ready().flush();
  }

  async clearConfig(): Promise<void> {
    this.ready().deleteSync('gateway_config');
    this.ready().deleteSync('tsg_outbox');
    await this.ready().flush();
  }

  loadPending(): PendingResult[] {
    const raw = String(this.ready().getSync('tsg_outbox', ''));
    if (raw.length === 0) {
      return [];
    }
    try {
      return JSON.parse(raw) as PendingResult[];
    } catch (e) {
      return [];
    }
  }

  async savePending(items: PendingResult[]): Promise<void> {
    this.ready().putSync('tsg_outbox', JSON.stringify(items));
    await this.ready().flush();
  }
}