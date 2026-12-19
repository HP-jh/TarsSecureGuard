import { asset } from '@kit.AssetStoreKit';
import { util } from '@kit.ArkTS';
import { BusinessError } from '@kit.BasicServicesKit';

export interface AssetTokenResult {
  ok: boolean;
  token: string;
  message: string;
}

const TOKEN_ALIAS: string = 'tsg_collab_token_v1';
const ERR_ASSET_EXISTS: number = 24000003;
const ERR_ASSET_NOT_FOUND: number = 24000002;

function stringToBytes(value: string): Uint8Array {
  const encoder = new util.TextEncoder();
  return encoder.encodeInto(value);
}

function bytesToString(raw: Uint8Array): string {
  const decoder = util.TextDecoder.create('utf-8', { ignoreBOM: true });
  return decoder.decodeToString(raw, { stream: false });
}

/**
 * 鸿蒙 Asset Store Kit 封装：把 tsgcol_ 客户端令牌交给系统关键资产服务加密保存，
 * 不再随普通 Preferences 落盘。同步接口自 API 12 起可用；不支持时由 SecurePrefs 回退并明示。
 */
export class AssetTokenStore {
  static supported(): boolean {
    try {
      return canIUse('SystemCapability.Security.Asset');
    } catch (e) {
      return false;
    }
  }

  private static aliasQuery(): asset.AssetMap {
    const query: asset.AssetMap = new Map();
    query.set(asset.Tag.ALIAS, stringToBytes(TOKEN_ALIAS));
    return query;
  }

  static async save(token: string): Promise<AssetTokenResult> {
    if (!AssetTokenStore.supported()) {
      return { ok: false, token: token, message: '当前系统不支持 Asset Store' };
    }
    try {
      const attr: asset.AssetMap = new Map();
      attr.set(asset.Tag.ALIAS, stringToBytes(TOKEN_ALIAS));
      attr.set(asset.Tag.SECRET, stringToBytes(token));
      attr.set(asset.Tag.ACCESSIBILITY, asset.Accessibility.DEVICE_FIRST_UNLOCKED);
      try {
        asset.addSync(attr);
        return { ok: true, token: token, message: '客户端令牌已存入 Asset Store' };
      } catch (addErr) {
        const code = (addErr as BusinessError).code;
        if (code !== ERR_ASSET_EXISTS) {
          throw addErr as Error;
        }
        const update: asset.AssetMap = new Map();
        update.set(asset.Tag.SECRET, stringToBytes(token));
        asset.updateSync(AssetTokenStore.aliasQuery(), update);
        return { ok: true, token: token, message: '客户端令牌已更新到 Asset Store' };
      }
    } catch (e) {
      return { ok: false, token: token, message: 'Asset Store 保存失败：' + (e as Error).message };
    }
  }

  static async load(): Promise<AssetTokenResult> {
    if (!AssetTokenStore.supported()) {
      return { ok: false, token: '', message: '当前系统不支持 Asset Store' };
    }
    try {
      const query = AssetTokenStore.aliasQuery();
      query.set(asset.Tag.RETURN_TYPE, asset.ReturnType.ALL);
      const rows = asset.querySync(query);
      if (rows.length === 0) {
        return { ok: false, token: '', message: 'Asset Store 中尚无客户端令牌' };
      }
      const raw = rows[0].get(asset.Tag.SECRET) as Uint8Array;
      if (raw === undefined || raw.length === 0) {
        return { ok: false, token: '', message: 'Asset Store 记录缺少令牌明文' };
      }
      const token = bytesToString(raw);
      if (!token.startsWith('tsgcol_')) {
        return { ok: false, token: '', message: 'Asset Store 中的令牌格式不合法' };
      }
      return { ok: true, token: token, message: '已从 Asset Store 读取客户端令牌' };
    } catch (e) {
      const code = (e as BusinessError).code;
      if (code === ERR_ASSET_NOT_FOUND) {
        return { ok: false, token: '', message: 'Asset Store 中尚无客户端令牌' };
      }
      return { ok: false, token: '', message: 'Asset Store 读取失败：' + (e as Error).message };
    }
  }

  static async remove(): Promise<void> {
    if (!AssetTokenStore.supported()) {
      return;
    }
    try {
      asset.removeSync(AssetTokenStore.aliasQuery());
    } catch (e) {
      const code = (e as BusinessError).code;
      if (code !== ERR_ASSET_NOT_FOUND) {
        // 删除失败不应阻塞本地配置清理，但调用方会重新保存时再次尝试覆盖。
      }
    }
  }
}