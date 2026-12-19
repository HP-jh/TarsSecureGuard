import { preferences } from '@kit.ArkData';
import { common } from '@kit.AbilityKit';
import { GatewayConfig } from './TsgProtocol';
import { AssetTokenStore } from './AssetTokenStore';

export interface PendingResult {
  taskId: string;
  status: string;
  result: string;
  error: string;
}

/**
 * 节点本地配置。
 * v5.6.0 起客户端令牌优先写入鸿蒙 Asset Store Kit（系统关键资产服务），
 * Preferences 仅保存 baseUrl / name / skills / intervalSec 等非敏感配置；
 * 老版本遗留的 Preferences 明文令牌会在读取时自动迁移并清空。
 * 不支持 Asset Store 的设备会回退 Preferences，并在设置页明确显示回退状态。
 */
export class SecurePrefs {
  private prefs: preferences.Preferences | null = null;
  private tokenStorage: string = 'unknown';

  async init(context: common.UIAbilityContext): Promise<void> {
    this.prefs = await preferences.getPreferences(context, 'tsg_harmony_prefs');
  }

  private ready(): preferences.Preferences {
    if (!this.prefs) {
      throw new Error('本地存储尚未初始化');
    }
    return this.prefs;
  }

  tokenStorageLabel(): string {
    switch (this.tokenStorage) {
      case 'asset':
        return 'Asset Store（系统加密存储）';
      case 'asset-migrated':
        return 'Asset Store（已从旧 Preferences 迁移）';
      case 'prefs-fallback':
        return 'Preferences 回退（Asset Store 不可用或写入失败）';
      case 'prefs-legacy':
        return 'Preferences 回退（本设备不支持 Asset Store）';
      default:
        return '尚未读取';
    }
  }

  async loadConfig(): Promise<GatewayConfig | null> {
    const raw = String(this.ready().getSync('gateway_config', ''));
    if (raw.length === 0) {
      return null;
    }
    try {
      const cfg = JSON.parse(raw) as GatewayConfig;
      const legacyToken = cfg.token ? cfg.token : '';
      const assetResult = await AssetTokenStore.load();
      let token = '';
      if (assetResult.ok) {
        token = assetResult.token;
        this.tokenStorage = 'asset';
        if (legacyToken.length > 0) {
          cfg.token = '';
          this.ready().putSync('gateway_config', JSON.stringify(cfg));
          await this.ready().flush();
        }
      } else if (legacyToken.length > 0) {
        token = legacyToken;
        if (AssetTokenStore.supported()) {
          const migrated = await AssetTokenStore.save(legacyToken);
          if (migrated.ok) {
            cfg.token = '';
            this.ready().putSync('gateway_config', JSON.stringify(cfg));
            await this.ready().flush();
            this.tokenStorage = 'asset-migrated';
          } else {
            this.tokenStorage = 'prefs-fallback';
          }
        } else {
          this.tokenStorage = 'prefs-legacy';
        }
      }
      if (!cfg.baseUrl || token.length === 0) {
        return null;
      }
      cfg.token = token;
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
    const stored = new GatewayConfig();
    stored.baseUrl = config.baseUrl;
    stored.name = config.name;
    stored.skills = config.skills;
    stored.intervalSec = config.intervalSec;
    const saved = await AssetTokenStore.save(config.token);
    if (saved.ok) {
      stored.token = '';
      this.tokenStorage = 'asset';
    } else {
      stored.token = config.token;
      this.tokenStorage = AssetTokenStore.supported() ? 'prefs-fallback' : 'prefs-legacy';
    }
    this.ready().putSync('gateway_config', JSON.stringify(stored));
    await this.ready().flush();
  }

  async clearConfig(): Promise<void> {
    this.ready().deleteSync('gateway_config');
    this.ready().deleteSync('tsg_outbox');
    await AssetTokenStore.remove();
    await this.ready().flush();
    this.tokenStorage = 'unknown';
  }

  /** 稳定的本机节点标识，仅用于分布式节点名片键名，不含任何设备硬件标识或令牌。 */
  async getOrCreateNodeId(): Promise<string> {
    let nodeId = String(this.ready().getSync('local_node_id', ''));
    if (nodeId.length === 0) {
      nodeId = 'harm-' + Date.now().toString(36) + '-' + Math.floor(Math.random() * 1679616).toString(36);
      this.ready().putSync('local_node_id', nodeId);
      await this.ready().flush();
    }
    return nodeId;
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