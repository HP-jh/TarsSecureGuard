import { distributedKVStore } from '@kit.ArkData';
import { common } from '@kit.AbilityKit';
import { BusinessError } from '@kit.BasicServicesKit';

export interface NodeCard {
  nodeId: string;
  name: string;
  role: string;
  skills: string[];
  protocol: string;
  updatedAt: number;
  source: string;
}

const STORE_ID: string = 'tsg_node_cards';
const CARD_PREFIX: string = 'node_';

function safeKey(nodeId: string): string {
  return nodeId.replace(/[^a-zA-Z0-9_-]/g, '');
}

function sanitizeCard(card: NodeCard): NodeCard | null {
  const nodeId = card.nodeId ? card.nodeId.substring(0, 64) : '';
  if (nodeId.length === 0) {
    return null;
  }
  const skills: string[] = [];
  if (card.skills) {
    for (let i = 0; i < card.skills.length && i < 16; i++) {
      skills.push(String(card.skills[i]).substring(0, 40));
    }
  }
  return {
    nodeId: nodeId,
    name: (card.name ? card.name : '鸿蒙节点').substring(0, 64),
    role: (card.role ? card.role : 'phone').substring(0, 24),
    skills: skills,
    protocol: (card.protocol ? card.protocol : 'tsg').substring(0, 32),
    updatedAt: card.updatedAt ? card.updatedAt : Date.now(),
    source: 'harmonyos'
  };
}

function parseCard(raw: string): NodeCard | null {
  try {
    const parsed = JSON.parse(raw) as NodeCard;
    return sanitizeCard(parsed);
  } catch (e) {
    return null;
  }
}

/**
 * 鸿蒙分布式键值数据库（distributedKVStore）节点名片同步。
 * 只允许白名单字段：nodeId/name/role/skills/protocol/updatedAt；绝不写入令牌、网关地址或任务正文。
 * 使用 S1 + encrypt 的 SingleKVStore，同账号可信设备间按需 PUSH_PULL 同步。
 */
export class DistributedCardStore {
  private kvManager: distributedKVStore.KVManager | null = null;
  private kvStore: distributedKVStore.SingleKVStore | null = null;
  private inited: boolean = false;
  private changeHandler: (() => void) | null = null;

  setOnChange(handler: () => void): void {
    this.changeHandler = handler;
  }

  private notifyChange(): void {
    if (this.changeHandler !== null) {
      this.changeHandler();
    }
  }

  async init(context: common.UIAbilityContext): Promise<string> {
    if (this.inited && this.kvStore !== null) {
      return '';
    }
    try {
      if (!canIUse('SystemCapability.DistributedDataManager.KVStore.Core')) {
        return '当前系统不支持分布式 KVStore';
      }
      const config: distributedKVStore.KVManagerConfig = {
        bundleName: 'io.tarssecureguard.harmony',
        context: context
      };
      const manager = distributedKVStore.createKVManager(config);
      this.kvManager = manager;
      const options: distributedKVStore.Options = {
        createIfMissing: true,
        encrypt: true,
        backup: false,
        autoSync: false,
        kvStoreType: distributedKVStore.KVStoreType.SINGLE_VERSION,
        securityLevel: distributedKVStore.SecurityLevel.S1
      };
      const store = await new Promise<distributedKVStore.SingleKVStore>(
        (resolve, reject) => {
          manager.getKVStore<distributedKVStore.SingleKVStore>(STORE_ID, options,
            (err: BusinessError, kvStore: distributedKVStore.SingleKVStore) => {
              if (err != undefined) {
                reject(new Error(err.message));
                return;
              }
              resolve(kvStore);
            });
        });
      this.kvStore = store;
      this.kvStore.on('dataChange', distributedKVStore.SubscribeType.SUBSCRIBE_TYPE_ALL,
        (notification: distributedKVStore.ChangeNotification) => {
          this.notifyChange();
        });
      this.inited = true;
      return '';
    } catch (e) {
      return '分布式名片库初始化失败：' + (e as Error).message;
    }
  }

  async publish(card: NodeCard, peerIds: string[]): Promise<string> {
    if (!this.inited || this.kvStore === null) {
      return '分布式名片库尚未初始化';
    }
    const safe = sanitizeCard(card);
    if (safe === null) {
      return '节点名片缺少合法 nodeId';
    }
    const keyId = safeKey(safe.nodeId);
    if (keyId.length === 0) {
      return '节点名片 nodeId 不合法';
    }
    const store = this.kvStore;
    try {
      await new Promise<void>((resolve, reject) => {
        store.put(CARD_PREFIX + keyId, JSON.stringify(safe), (err: BusinessError) => {
          if (err != undefined) {
            reject(new Error(err.message));
            return;
          }
          resolve();
        });
      });
    } catch (e) {
      return '节点名片写入失败：' + (e as Error).message;
    }
    if (peerIds.length > 0) {
      try {
        store.sync(peerIds, distributedKVStore.SyncMode.PUSH_PULL, 1000);
      } catch (e) {
        return '节点名片已保存，但同步失败：' + (e as Error).message;
      }
    }
    this.notifyChange();
    return '';
  }

  async loadAll(): Promise<NodeCard[]> {
    if (!this.inited || this.kvStore === null) {
      return [];
    }
    const store = this.kvStore;
    return new Promise<NodeCard[]>((resolve) => {
      try {
        store.getEntries(CARD_PREFIX, (err: BusinessError, entries: distributedKVStore.Entry[]) => {
          if (err != undefined || entries == undefined) {
            resolve([]);
            return;
          }
          const cards: NodeCard[] = [];
          for (let i = 0; i < entries.length; i++) {
            const rawValue = entries[i].value.value;
            if (typeof rawValue === 'string') {
              const card = parseCard(rawValue);
              if (card !== null) {
                cards.push(card);
              }
            }
          }
          cards.sort((a: NodeCard, b: NodeCard) => b.updatedAt - a.updatedAt);
          resolve(cards);
        });
      } catch (e) {
        resolve([]);
      }
    });
  }
}