import { AbilityConstant, UIAbility, Want } from '@kit.AbilityKit';
import { hilog } from '@kit.PerformanceAnalysisKit';
import { window } from '@kit.ArkUI';
import { BackgroundKeeper } from '../core/BackgroundKeeper';
import { SoftBusHub } from '../core/SoftBusHub';

const DOMAIN = 0x0000;
const TAG = 'TsgHarmony';

export default class EntryAbility extends UIAbility {
  onCreate(want: Want, launchParam: AbilityConstant.LaunchParam): void {
    hilog.info(DOMAIN, TAG, 'EntryAbility onCreate');
    SoftBusHub.ensureStorage();
    this.restoreContinuation(want, launchParam);
  }

  onDestroy(): void {
    hilog.info(DOMAIN, TAG, 'EntryAbility onDestroy');
    BackgroundKeeper.stop(this.context).then((_error: string) => {
      hilog.info(DOMAIN, TAG, 'background keeper stopped on destroy');
    }).catch((_e: Error) => {
      hilog.warn(DOMAIN, TAG, 'stop background keeper on destroy failed');
    });
  }

  private loadIndex(windowStage: window.WindowStage): void {
    windowStage.loadContent('pages/Index', (err) => {
      if (err.code) {
        hilog.error(DOMAIN, TAG, 'loadContent failed: %{public}s', JSON.stringify(err));
        return;
      }
      hilog.info(DOMAIN, TAG, 'loadContent succeeded');
    });
  }

  onWindowStageCreate(windowStage: window.WindowStage): void {
    hilog.info(DOMAIN, TAG, 'EntryAbility onWindowStageCreate');
    this.loadIndex(windowStage);
  }

  // 应用接续在目标设备拉起时会走 onWindowStageRestore 而不是 onWindowStageCreate，
  // 两个入口都加载 Index，避免迁移后出现空白窗口。
  onWindowStageRestore(windowStage: window.WindowStage): void {
    hilog.info(DOMAIN, TAG, 'EntryAbility onWindowStageRestore');
    this.loadIndex(windowStage);
  }

  onWindowStageDestroy(): void {
    hilog.info(DOMAIN, TAG, 'EntryAbility onWindowStageDestroy');
  }

  onForeground(): void {
    hilog.info(DOMAIN, TAG, 'EntryAbility onForeground');
  }

  onBackground(): void {
    hilog.info(DOMAIN, TAG, 'EntryAbility onBackground');
  }

  onNewWant(want: Want, launchParam: AbilityConstant.LaunchParam): void {
    hilog.info(DOMAIN, TAG, 'EntryAbility onNewWant');
    this.restoreContinuation(want, launchParam);
  }

  private restoreContinuation(want: Want, launchParam: AbilityConstant.LaunchParam): void {
    if (launchParam.launchReason !== AbilityConstant.LaunchReason.CONTINUATION) {
      return;
    }
    const params = want.parameters;
    if (params === undefined) {
      return;
    }
    const tab = params['tsg_tab'] as number;
    if (tab !== undefined && typeof tab === 'number') {
      AppStorage.setOrCreate<number>('tsg_continue_tab', tab);
    }
    const taskId = params['tsg_task_id'] as string;
    if (taskId !== undefined && typeof taskId === 'string' && taskId.length > 0) {
      AppStorage.setOrCreate<string>('tsg_continue_task', taskId);
    }
    AppStorage.setOrCreate<boolean>('tsg_continue_restored', true);
    hilog.info(DOMAIN, TAG, 'continuation state restored');
  }

  // 应用接续：只传递当前页签和选中任务 ID 等非敏感界面状态，绝不传递令牌与配置明文。
  onContinue(wantParam: Record<string, Object>): AbilityConstant.OnContinueResult {
    try {
      const tab = AppStorage.get<number>('tsg_current_tab');
      if (tab !== undefined) {
        wantParam['tsg_tab'] = tab;
      }
      const taskId = AppStorage.get<string>('tsg_current_task_id');
      if (taskId !== undefined && taskId.length > 0) {
        wantParam['tsg_task_id'] = taskId;
      }
      wantParam['tsg_protocol'] = '5.6.1';
    } catch (e) {
      hilog.warn(DOMAIN, TAG, 'onContinue snapshot unavailable');
    }
    return AbilityConstant.OnContinueResult.AGREE;
  }

  // 分布式软总线接收端：对端通过协同拉起本设备时接受会话并进入 SoftBusHub 统一监听。
  onCollaborate(wantParam: Record<string, Object>): AbilityConstant.CollaborateResult {
    hilog.info(DOMAIN, TAG, 'EntryAbility onCollaborate');
    SoftBusHub.handleCollaborate(this.context, wantParam);
    return 0;
  }
}