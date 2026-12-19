import core from 'libtsgcore.so';

export interface CoreRunResult {
  ok: boolean;
  raw: string;
  error: string;
}

/**
 * Go 核心（HAP 内 bin）桥接。
 * 只有 G3 真机门禁（HAP 构建 + 2in1 运行 + 权限/路径验证）全部通过后，
 * 才由 CollabNode/BeaconListener 切换到本桥接；在那之前 ArkTS 核心仍是默认路径。
 */
export class GoCoreBridge {
  static available(): boolean {
    return typeof core.run === 'function';
  }

  static run(args: string[], stdinText: string): CoreRunResult {
    try {
      const raw: string = core.run(args, stdinText);
      let ok = false;
      try {
        const parsed = JSON.parse(raw) as Record<string, Object>;
        ok = parsed['ok'] === true;
      } catch (e) {
        ok = false;
        return { ok: false, raw: raw, error: 'Go 核心输出不是有效 JSON' };
      }
      return { ok: ok, raw: raw, error: ok ? '' : raw };
    } catch (e) {
      return { ok: false, raw: '', error: '调用 Go 核心桥接失败：' + (e as Error).message };
    }
  }

  static version(): string {
    return GoCoreBridge.run(['version'], '').raw;
  }
}