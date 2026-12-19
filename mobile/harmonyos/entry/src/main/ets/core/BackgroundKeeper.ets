import { backgroundTaskManager } from '@kit.BackgroundTasksKit';
import { common, wantAgent, WantAgent } from '@kit.AbilityKit';
import { notificationManager } from '@kit.NotificationKit';
import { BusinessError } from '@kit.BasicServicesKit';

export interface BackgroundResult {
  ok: boolean;
  message: string;
}

const ENTRY_BUNDLE: string = 'io.tarssecureguard.harmony';
const ENTRY_ABILITY: string = 'EntryAbility';

/**
 * 鸿蒙长时任务（Background Tasks Kit）封装。
 * 仅在用户主动点击“开启后台守护”时申请；系统通知栏会显示 dataTransfer 长时任务，
 * 用于在锁屏/切后台时保持协作节点心跳与软总线控制面连接，不做后台静默拉起。
 */
export class BackgroundKeeper {
  private static running: boolean = false;

  static isRunning(): boolean {
    return BackgroundKeeper.running;
  }

  static async start(context: common.UIAbilityContext): Promise<BackgroundResult> {
    if (BackgroundKeeper.running) {
      return { ok: true, message: '后台守护已在运行' };
    }
    try {
      await notificationManager.requestEnableNotification(context);
    } catch (e) {
      const code = (e as BusinessError).code;
      if (code === 1600004) {
        return { ok: false, message: '通知权限未开启，无法启动后台守护（长时任务需要通知栏提示）' };
      }
    }
    try {
      const info: wantAgent.WantAgentInfo = {
        wants: [{
          bundleName: ENTRY_BUNDLE,
          abilityName: ENTRY_ABILITY
        }],
        actionType: wantAgent.OperationType.START_ABILITY,
        requestCode: 0,
        actionFlags: [wantAgent.WantAgentFlags.UPDATE_PRESENT_FLAG]
      };
      const agent: WantAgent = await wantAgent.getWantAgent(info);
      await backgroundTaskManager.startBackgroundRunning(context, ['dataTransfer'], agent);
      BackgroundKeeper.running = true;
      return { ok: true, message: '后台守护已开启：切后台/锁屏时保持节点心跳与协同会话' };
    } catch (e) {
      const err = e as BusinessError;
      BackgroundKeeper.running = false;
      return { ok: false, message: '开启后台守护失败（' + err.code + '）：' + err.message };
    }
  }

  static async stop(context: common.UIAbilityContext): Promise<string> {
    if (!BackgroundKeeper.running) {
      return '';
    }
    try {
      await backgroundTaskManager.stopBackgroundRunning(context);
      BackgroundKeeper.running = false;
      return '';
    } catch (e) {
      const err = e as BusinessError;
      BackgroundKeeper.running = false;
      return '停止后台守护失败（' + err.code + '）：' + err.message;
    }
  }
}