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
 *
 * v5.6.1 起 N-API 额外暴露 runAsync（Promise，工作线程执行），
 * 避免同步 run 在 60 秒超时窗口内阻塞 ArkUI 主线程。
 */
export class GoCoreBridge {
  static available(): boolean {
    return typeof core.run === 'function';
  }

  static availableAsync(): boolean {
    return typeof core.runAsync === 'function';
  }

  private static parseRaw(raw: string): CoreRunResult {
    let ok = false;
    try {
      const parsed = JSON.parse(raw) as Record<string, Object>;
      ok = parsed['ok'] === true;
    } catch (e) {
      return { ok: false, raw: raw, error: 'Go 核心输出不是有效 JSON' };
    }
    return { ok: ok, raw: raw, error: ok ? '' : raw };
  }

  static run(args: string[], stdinText: string): CoreRunResult {
    try {
      const raw: string = core.run(args, stdinText);
      return GoCoreBridge.parseRaw(raw);
    } catch (e) {
      return { ok: false, raw: '', error: '调用 Go 核心桥接失败：' + (e as Error).message };
    }
  }

  /** 优先走异步工作线程；旧 .so 未导出 runAsync 时回退同步 run。 */
  static runAsync(args: string[], stdinText: string): Promise<CoreRunResult> {
    return new Promise<CoreRunResult>((resolve) => {
      if (!GoCoreBridge.availableAsync()) {
        resolve(GoCoreBridge.run(args, stdinText));
        return;
      }
      try {
        const pending = core.runAsync(args, stdinText) as Promise<string>;
        pending.then((raw: string) => {
          resolve(GoCoreBridge.parseRaw(raw));
        }).catch((e: Error) => {
          resolve({ ok: false, raw: '', error: '调用 Go 核心异步桥接失败：' + (e.message ? e.message : '未知错误') });
        });
      } catch (e) {
        resolve({ ok: false, raw: '', error: '调用 Go 核心异步桥接失败：' + (e as Error).message });
      }
    });
  }

  static version(): string {
    return GoCoreBridge.run(['version'], '').raw;
  }

  static versionAsync(): Promise<CoreRunResult> {
    return GoCoreBridge.runAsync(['version'], '');
  }
}