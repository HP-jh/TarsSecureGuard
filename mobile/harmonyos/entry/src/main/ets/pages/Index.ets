import { common } from '@kit.AbilityKit';
import { deviceInfo, pasteboard } from '@kit.BasicServicesKit';
import { BeaconInfo, ErrorText, GatewayConfig, GatewayUrl, RuntimeState, TaskSummary, TokenMask } from '../core/TsgProtocol';
import { CollabNode } from '../core/CollabNode';
import { SecurePrefs } from '../core/SecurePrefs';
import { UdpBeacon } from '../core/BeaconListener';
import { DistributedPeer, OhosDistributed } from '../core/OhosDistributed';
import { SoftBusHub } from '../core/SoftBusHub';
import { BackgroundKeeper } from '../core/BackgroundKeeper';
import { DistributedCardStore, NodeCard } from '../core/DistributedCardStore';

@Component
struct SectionCard {
  @Prop title: string = '';
  @Prop subtitle: string = '';
  @BuilderParam content: () => void = this.emptyContent;

  @Builder
  emptyContent() {
  }

  build() {
    Column({ space: 9 }) {
      Text(this.title).fontSize(16).fontWeight(FontWeight.Bold).fontColor('#E6EDF3')
      Text(this.subtitle).fontSize(12).fontColor('#9AA7B8').lineHeight(18)
      Divider().color('#1C2940')
      this.content()
    }
    .width('100%').alignItems(HorizontalAlign.Start).padding(16)
    .backgroundColor('#101A2D').borderRadius(18)
    .border({ width: 1, color: '#1E2D47' })
  }
}

@Entry
@Component
struct Index {
  @State isWide: boolean = false;
  @State tab: number = 0;
  @State config: GatewayConfig | null = null;
  @State runtime: RuntimeState = new RuntimeState();
  @State beacons: BeaconInfo[] = [];
  @State scanning: boolean = false;
  @State busy: boolean = false;
  @State message: string = '';
  @State url: string = '';
  @State token: string = '';
  @State name: string = '鸿蒙设备节点';
  @State intervalText: string = '15';
  @State echoOn: boolean = true;
  @State bridgeOn: boolean = false;
  @State menuTaskId: string = '';
  @State selectedTaskId: string = '';
  @State nativePeers: DistributedPeer[] = [];
  @State nativeBusy: boolean = false;
  @State nativeNote: string = '尚未授权分布式数据同步；授权后读取系统可信组网设备。';
  @State softBusBusy: boolean = false;
  @State softBusNote: string = '尚未建立软总线协同会话';
  @State controlText: string = 'tsg.hello {"protocol":"tsg-control/1"}';
  @StorageLink('tsg_softbus_logs') softBusLogs: string[] = [];
  @StorageLink('tsg_softbus_connected') softBusConnected: boolean = false;
  @StorageLink('tsg_softbus_session') softBusSession: number = -1;
  @State nodeCards: NodeCard[] = [];
  @State cardNote: string = '尚未同步分布式节点名片';
  @State backgroundOn: boolean = false;
  @State backgroundNote: string = '后台守护未开启（手动开启后通知栏会显示 dataTransfer 长时任务）';
  @State tokenStorageNote: string = '尚未读取';

  private prefs: SecurePrefs = new SecurePrefs();
  private cardStore: DistributedCardStore = new DistributedCardStore();
  private timerId: number = -1;
  private isPc: boolean = String(deviceInfo.deviceType) === '2in1';

  aboutToAppear(): void {
    SoftBusHub.ensureStorage();
    const restoredTab = AppStorage.get<number>('tsg_continue_tab');
    if (restoredTab !== undefined && restoredTab >= 0 && restoredTab <= 2) {
      this.setTab(restoredTab);
    }
    const restoredTask = AppStorage.get<string>('tsg_continue_task');
    if (restoredTask !== undefined && restoredTask.length > 0) {
      this.selectedTaskId = restoredTask;
      AppStorage.setOrCreate<string>('tsg_current_task_id', restoredTask);
    }
    AppStorage.setOrCreate<number>('tsg_continue_tab', -1);
    AppStorage.setOrCreate<string>('tsg_continue_task', '');
    this.bootstrap();
  }

  setTab(index: number): void {
    this.tab = index;
    AppStorage.setOrCreate<number>('tsg_current_tab', index);
  }

  aboutToDisappear(): void {
    this.stopLoop();
  }

  async bootstrap(): Promise<void> {
    try {
      const ctx = getContext(this) as common.UIAbilityContext;
      await this.prefs.init(ctx);
      const cfg = await this.prefs.loadConfig();
      this.tokenStorageNote = this.prefs.tokenStorageLabel();
      if (cfg !== null) {
        this.applyConfig(cfg);
        this.startLoop();
        this.syncNow();
      }
    } catch (e) {
      this.message = '初始化本地存储失败：' + (e as Error).message;
    }
  }

  applyConfig(cfg: GatewayConfig): void {
    this.config = cfg;
    this.url = cfg.baseUrl;
    this.token = cfg.token;
    this.name = cfg.name;
    this.intervalText = String(cfg.intervalSec);
    this.echoOn = cfg.skills.includes('harmony.echo');
    this.bridgeOn = cfg.skills.includes('harmony.bridge');
  }

  startLoop(): void {
    this.stopLoop();
    if (this.config === null) {
      return;
    }
    const seconds = this.config.intervalSec < 10 ? 10 : this.config.intervalSec;
    this.timerId = setInterval(() => {
      this.syncNow();
    }, seconds * 1000);
  }

  stopLoop(): void {
    if (this.timerId >= 0) {
      clearInterval(this.timerId);
      this.timerId = -1;
    }
  }

  async syncNow(): Promise<void> {
    if (this.busy || this.config === null) {
      return;
    }
    this.busy = true;
    try {
      this.runtime = await CollabNode.tick(this.config, this.prefs, this.runtime);
    } catch (e) {
      this.runtime = CollabNode.failed(this.runtime, ErrorText.describe(e as Error));
    } finally {
      this.busy = false;
    }
  }

  async saveConfig(): Promise<void> {
    try {
      const normalized = GatewayUrl.normalize(this.url);
      if (this.token.trim().length === 0) {
        this.message = '客户端令牌不能为空（tsgcol_ 开头）';
        return;
      }
      if (!this.echoOn && !this.bridgeOn) {
        this.message = '至少启用一个本机技能（harmony.echo 或 harmony.bridge）';
        return;
      }
      const parsedInterval = Number(this.intervalText);
      const interval = Number.isInteger(parsedInterval) && parsedInterval >= 10 && parsedInterval <= 120 ? parsedInterval : 15;
      const cfg = new GatewayConfig();
      cfg.baseUrl = normalized;
      cfg.token = this.token.trim();
      cfg.name = this.name.trim().length > 0 ? this.name.trim() : '鸿蒙设备节点';
      const enabledSkills: string[] = [];
      if (this.echoOn) {
        enabledSkills.push('harmony.echo');
      }
      if (this.bridgeOn) {
        enabledSkills.push('harmony.bridge');
      }
      cfg.skills = enabledSkills;
      cfg.intervalSec = interval;
      await this.prefs.saveConfig(cfg);
      this.tokenStorageNote = this.prefs.tokenStorageLabel();
      this.config = cfg;
      this.intervalText = String(interval);
      this.message = '配置已保存，正在连接网关…';
      this.startLoop();
      this.syncNow();
    } catch (e) {
      this.message = (e as Error).message;
    }
  }

  stopNode(): void {
    this.stopLoop();
    this.stopBackground();
    this.runtime = CollabNode.failed(this.runtime, '已停止伴随节点');
    this.runtime.running = false;
    this.message = '已停止节点轮询';
  }

  async clearNode(): Promise<void> {
    this.stopLoop();
    await this.stopBackground();
    try {
      await this.prefs.clearConfig();
    } catch (e) {
      this.message = '清除本地配置失败：' + (e as Error).message;
      return;
    }
    this.config = null;
    this.url = '';
    this.token = '';
    this.name = '鸿蒙设备节点';
    this.intervalText = '15';
    this.echoOn = true;
    this.bridgeOn = false;
    this.runtime = new RuntimeState();
    this.beacons = [];
    this.tokenStorageNote = '尚未读取';
    this.message = '已清除本机配置';
  }

  async toggleBackground(): Promise<void> {
    const ctx = getContext(this) as common.UIAbilityContext;
    if (this.backgroundOn || BackgroundKeeper.isRunning()) {
      const err = await BackgroundKeeper.stop(ctx);
      this.backgroundOn = false;
      this.backgroundNote = err.length > 0 ? err : '后台守护已关闭';
      return;
    }
    if (this.config === null) {
      this.backgroundNote = '请先保存并连接网关，再开启后台守护';
      return;
    }
    const result = await BackgroundKeeper.start(ctx);
    this.backgroundOn = result.ok;
    this.backgroundNote = result.message;
  }

  async stopBackground(): Promise<void> {
    if (!this.backgroundOn && !BackgroundKeeper.isRunning()) {
      return;
    }
    const ctx = getContext(this) as common.UIAbilityContext;
    const err = await BackgroundKeeper.stop(ctx);
    this.backgroundOn = false;
    this.backgroundNote = err.length > 0 ? err : '后台守护已关闭';
  }

  async connectPeer(peer: DistributedPeer): Promise<void> {
    if (this.softBusBusy) {
      return;
    }
    this.softBusBusy = true;
    try {
      const ctx = getContext(this) as common.UIAbilityContext;
      const result = await SoftBusHub.openSource(ctx, peer);
      this.softBusNote = result.message;
    } catch (e) {
      this.softBusNote = '建立软总线会话失败：' + (e as Error).message;
    } finally {
      this.softBusBusy = false;
    }
  }

  async sendControlText(): Promise<void> {
    const text = this.controlText.trim();
    const error = await SoftBusHub.sendText(text);
    if (error.length > 0) {
      this.softBusNote = error;
      return;
    }
    this.softBusNote = '控制文本已通过软总线发送';
  }

  disconnectSoftBus(): void {
    SoftBusHub.closeSource();
    this.softBusNote = '已断开软总线会话';
  }

  async refreshCards(): Promise<void> {
    this.nodeCards = await this.cardStore.loadAll();
    if (this.nodeCards.length > 0) {
      this.cardNote = '分布式 KVStore 中共有 ' + this.nodeCards.length + ' 条节点名片';
    }
  }

  async publishLocalCard(peers: DistributedPeer[]): Promise<void> {
    if (this.config === null) {
      this.cardNote = '尚未配置网关，本机节点名片未发布';
      return;
    }
    try {
      const nodeId = await this.prefs.getOrCreateNodeId();
      const card: NodeCard = {
        nodeId: nodeId,
        name: this.config.name,
        role: this.isPc ? '2in1' : 'phone',
        skills: this.config.skills,
        protocol: 'tsg/5.6.2',
        updatedAt: Date.now(),
        source: 'harmonyos'
      };
      const peerIds: string[] = [];
      for (let i = 0; i < peers.length; i++) {
        peerIds.push(peers[i].networkId);
      }
      const error = await this.cardStore.publish(card, peerIds);
      if (error.length > 0) {
        this.cardNote = error;
        return;
      }
      this.cardNote = peers.length > 0
        ? '本机节点名片已写入并请求同步到 ' + peers.length + ' 台可信设备'
        : '本机节点名片已写入（当前无可信设备可同步）';
      await this.refreshCards();
    } catch (e) {
      this.cardNote = '发布节点名片失败：' + (e as Error).message;
    }
  }

  async scanBeacons(): Promise<void> {
    if (this.scanning) {
      return;
    }
    this.scanning = true;
    this.message = '正在监听 UDP 18891 的 TSG-DISCOVER/1 信标（约 4 秒）…';
    try {
      const list = await UdpBeacon.scan(4000);
      this.beacons = list;
      this.message = list.length === 0 ? '未发现网关信标：确认同一局域网，或手动填写网关地址' : '发现 ' + list.length + ' 个网关节点';
    } catch (e) {
      this.message = '局域网发现失败：' + (e as Error).message;
    } finally {
      this.scanning = false;
    }
  }

  async refreshNativePeers(): Promise<void> {
    if (this.nativeBusy) {
      return;
    }
    this.nativeBusy = true;
    try {
      const ctx = getContext(this) as common.UIAbilityContext;
      const permission = await OhosDistributed.requestPermission(ctx);
      if (!permission.granted) {
        this.nativeNote = permission.message;
        this.nativePeers = [];
        return;
      }
      const peers = OhosDistributed.listTrustedPeers();
      this.nativePeers = peers;
      this.nativeNote = (peers.length === 0
        ? '已授权，但系统可信组网设备列表为空：请确认双端登录同一华为账号、开启 WLAN/蓝牙并完成组网'
        : '已读取 ' + peers.length + ' 台系统可信组网设备') + '。' + OhosDistributed.describeCapability();
      const initError = await this.cardStore.init(ctx);
      if (initError.length === 0) {
        this.cardStore.setOnChange(() => {
          this.refreshCards();
        });
        await this.publishLocalCard(peers);
        await this.refreshCards();
      } else {
        this.cardNote = initError;
      }
    } catch (e) {
      this.nativeNote = '读取鸿蒙分布式设备失败：' + (e as Error).message;
    } finally {
      this.nativeBusy = false;
    }
  }

  copyText(text: string): void {
    try {
      const data = pasteboard.createData(pasteboard.MIMETYPE_TEXT_PLAIN, text);
      pasteboard.getSystemPasteboard().setData(data).then(() => {
        this.message = '已复制到剪贴板';
      }).catch(() => {
        this.message = '复制失败：系统拒绝访问剪贴板';
      });
    } catch (e) {
      this.message = '复制失败：' + (e as Error).message;
    }
  }

  roleLabel(): string {
    return this.isPc ? '鸿蒙电脑控制台' : '鸿蒙手机伴随节点';
  }

  statusColor(): string {
    return this.runtime.connected ? '#3FB950' : (this.runtime.running ? '#58A6FF' : '#8B949E');
  }

  statusText(): string {
    if (this.runtime.connected) {
      return '节点在线';
    }
    return this.runtime.running ? '正在连接 / 重试' : '节点未运行';
  }

  taskColor(status: string): string {
    if (status === 'completed') {
      return '#3FB950';
    }
    if (status === 'failed') {
      return '#F85149';
    }
    if (status === 'running') {
      return '#39C5CF';
    }
    return '#58A6FF';
  }

  @Builder TopBar() {
    Row() {
      Row() {
        Text('T')
          .fontSize(20).fontWeight(FontWeight.Black).fontColor('#FFFFFF')
          .textAlign(TextAlign.Center).width(36).height(36)
          .backgroundColor('#3B82F6').borderRadius(11)
        Column() {
          Text('TarsSecureGuard')
            .fontSize(18).fontWeight(FontWeight.Bold).fontColor('#E6EDF3')
          Text(this.roleLabel() + ' · HarmonyOS ArkTS')
            .fontSize(11).fontColor('#9AA7B8').margin({ top: 2 })
        }.alignItems(HorizontalAlign.Start).margin({ left: 10 })
      }.layoutWeight(1)
      Text('v5.6.2')
        .fontSize(11).fontColor('#39C5CF').fontWeight(FontWeight.SemiBold)
        .backgroundColor('#1A2538').borderRadius(10).padding({ left: 9, right: 9, top: 4, bottom: 4 })
    }
    .width('100%').padding({ left: 16, right: 16, top: 10, bottom: 10 })
    .backgroundColor('#0A1120')
    .border({ width: { bottom: 1 }, color: '#1C2940' })
  }

  @Builder NavRail() {
    Column({ space: 8 }) {
      Text('控制台').fontSize(10).fontColor('#6E7F96').letterSpacing(1).margin({ left: 10, bottom: 2 })
      this.NavItem('概览', 0, '◈')
      this.NavItem('任务', 1, '☰')
      this.NavItem('设置', 2, '⚙')
      Blank()
      Text('Ctrl/⌘ 提示').fontSize(10).fontColor('#6E7F96').margin({ left: 10 })
      Text('F5 同步 · 1/2/3 切页').fontSize(10).fontColor('#6E7F96').margin({ left: 10, bottom: 8 })
    }
    .width(148).height('100%').padding({ top: 14 }).backgroundColor('#0A1120')
    .border({ width: { right: 1 }, color: '#1C2940' })
  }

  @Builder NavItem(label: string, index: number, glyph: string) {
    Row() {
      Text(glyph).fontSize(14).fontColor(this.tab === index ? '#58A6FF' : '#6E7F96').width(22)
      Text(label).fontSize(13).fontColor(this.tab === index ? '#E6EDF3' : '#9AA7B8')
        .fontWeight(this.tab === index ? FontWeight.Bold : FontWeight.Medium)
    }
    .width('100%').height(40).padding({ left: 10 })
    .backgroundColor(this.tab === index ? '#172746' : Color.Transparent)
    .borderRadius(11).margin({ left: 8, right: 8 })
    .onClick(() => { this.setTab(index); })
    .hoverEffect(HoverEffect.Auto)
  }

  @Builder BottomTabs() {
    Row({ space: 8 }) {
      ForEach(['概览', '任务', '设置'], (label: string, index: number) => {
        Text(label)
          .fontSize(13).fontWeight(this.tab === index ? FontWeight.Bold : FontWeight.Medium)
          .fontColor(this.tab === index ? '#E6EDF3' : '#9AA7B8')
          .textAlign(TextAlign.Center).layoutWeight(1).height(38)
          .backgroundColor(this.tab === index ? '#1B2E52' : Color.Transparent)
          .borderRadius(12)
          .onClick(() => { this.setTab(index); })
      })
    }
    .width('100%').padding({ left: 12, right: 12, top: 7, bottom: 8 }).backgroundColor('#0A1120')
    .border({ width: { top: 1 }, color: '#1C2940' })
  }

  @Builder SidePanel() {
    Column({ space: 10 }) {
      Text('节点状态').fontSize(12).fontColor('#9AA7B8').fontWeight(FontWeight.SemiBold)
      Row() {
        Text('●').fontSize(10).fontColor(this.statusColor())
        Text(' ' + this.statusText()).fontSize(13).fontColor('#E6EDF3').fontWeight(FontWeight.SemiBold)
      }
      Text(this.runtime.status).fontSize(11.5).fontColor('#9AA7B8').lineHeight(17)
      if (this.config !== null) {
        Text(this.config.baseUrl).fontSize(11).fontColor('#39C5CF').maxLines(1).textOverflow({ overflow: TextOverflow.Ellipsis })
        Text(TokenMask.mask(this.config.token)).fontSize(11).fontColor('#9AA7B8')
        Text('技能：' + this.config.skills.join(' · ')).fontSize(11).fontColor('#9AA7B8')
        Text('收件箱 ' + this.runtime.tasks.length + ' · 待处理 ' + this.runtime.pending + ' · 间隔 ' + this.config.intervalSec + 's')
          .fontSize(11).fontColor('#9AA7B8').lineHeight(16)
      } else {
        Text('尚未配置网关').fontSize(11.5).fontColor('#9AA7B8')
      }
      Divider().color('#1C2940')
      Text('近期日志').fontSize(12).fontColor('#9AA7B8').fontWeight(FontWeight.SemiBold)
      if (this.runtime.logs.length === 0) {
        Text('暂无日志').fontSize(11).fontColor('#6E7F96')
      }
      ForEach(this.runtime.logs.slice(0, 12), (line: string, index: number) => {
        Text(line).fontSize(10.5).fontColor('#8A9BB2').lineHeight(16)
      }, (line: string, index: number) => index + line)
    }
    .width(264).height('100%').padding(14).alignItems(HorizontalAlign.Start)
    .backgroundColor('#09101D').border({ width: { left: 1 }, color: '#1C2940' })
  }

  @Builder PageBody() {
    if (this.tab === 0) {
      this.OverviewPage()
    } else if (this.tab === 1) {
      this.TasksPage()
    } else {
      this.SettingsPage()
    }
  }

  @Builder HeroCard() {
    Column({ space: 8 }) {
      Row() {
        Text('●').fontSize(11).fontColor(this.statusColor())
        Text(' ' + this.statusText()).fontSize(15).fontWeight(FontWeight.SemiBold).fontColor('#E6EDF3')
        Blank()
        if (this.runtime.running) {
          Text('轮询中').fontSize(10.5).fontColor('#3FB950').backgroundColor('#16301F')
            .borderRadius(9).padding({ left: 8, right: 8, top: 3, bottom: 3 })
        }
      }.width('100%')
      Text(this.runtime.status).fontSize(13).fontColor('#CDDAEB').lineHeight(19)
      if (this.config !== null) {
        Row() {
          Text(this.config.baseUrl).fontSize(12).fontColor('#39C5CF').layoutWeight(1)
            .maxLines(1).textOverflow({ overflow: TextOverflow.Ellipsis })
          Text(TokenMask.mask(this.config.token)).fontSize(11).fontColor('#9AA7B8')
        }.width('100%')
        Text('技能：' + this.config.skills.join(' · ') + '  ·  ' + this.runtime.agent)
          .fontSize(11).fontColor('#9AA7B8')
      } else {
        Text('填入网关地址与 tsgcol_ 客户端令牌后保存；网关需启用协作面。')
          .fontSize(12).fontColor('#9AA7B8').lineHeight(18)
      }
      Row({ space: 8 }) {
        Button(this.busy ? '同步中…' : '立即同步（F5）')
          .layoutWeight(1).height(40).fontSize(13).fontColor('#FFFFFF')
          .backgroundColor('#2563EB').borderRadius(11)
          .enabled(this.config !== null && !this.busy)
          .onClick(() => { this.syncNow(); })
        if (this.runtime.running) {
          Button('停止节点').layoutWeight(1).height(40).fontSize(13).fontColor('#E6EDF3')
            .backgroundColor('#1B2740').borderRadius(11)
            .onClick(() => { this.stopNode(); })
        }
      }.width('100%').margin({ top: 4 })
    }
    .width('100%').alignItems(HorizontalAlign.Start).padding(18).borderRadius(22)
    .linearGradient({
      angle: 135,
      colors: [[this.runtime.connected ? '#12304A' : '#1D2338', 0.0], ['#16264A', 0.55], ['#0E1626', 1.0]]
    })
    .border({ width: 1, color: '#2A3B5C' })
  }

  @Builder PairForm() {
    SectionCard({ title: '连接网关', subtitle: '客户端令牌与网关管理登录令牌相互独立；本机不保存网关私钥。' }) {
      Column({ space: 9 }) {
        Text('网关地址（如 http://192.168.1.10:18889）').fontSize(11).fontColor('#9AA7B8')
        TextInput({ placeholder: 'http://192.168.1.10:18889', text: this.url })
          .height(42).fontSize(13).fontColor('#E6EDF3').backgroundColor('#0B1322')
          .borderRadius(11).border({ width: 1, color: '#24354F' })
          .onChange((value: string) => { this.url = value; })
        Text('客户端令牌 tsgcol_…').fontSize(11).fontColor('#9AA7B8')
        TextInput({ placeholder: 'tsgcol_…', text: this.token })
          .type(InputType.Password).height(42).fontSize(13).fontColor('#E6EDF3').backgroundColor('#0B1322')
          .borderRadius(11).border({ width: 1, color: '#24354F' })
          .onChange((value: string) => { this.token = value; })
        Row({ space: 8 }) {
          Column({ space: 4 }) {
            Text('节点名称').fontSize(11).fontColor('#9AA7B8')
            TextInput({ text: this.name }).height(40).fontSize(13).fontColor('#E6EDF3')
              .backgroundColor('#0B1322').borderRadius(11).border({ width: 1, color: '#24354F' })
              .onChange((value: string) => { this.name = value; })
          }.layoutWeight(2).alignItems(HorizontalAlign.Start)
          Column({ space: 4 }) {
            Text('间隔（10–120s）').fontSize(11).fontColor('#9AA7B8')
            TextInput({ text: this.intervalText }).type(InputType.Number).height(40).fontSize(13).fontColor('#E6EDF3')
              .backgroundColor('#0B1322').borderRadius(11).border({ width: 1, color: '#24354F' })
              .onChange((value: string) => { this.intervalText = value; })
          }.layoutWeight(1).alignItems(HorizontalAlign.Start)
        }.width('100%')
        Row() {
          Column({ space: 2 }) {
            Text('harmony.echo').fontSize(12.5).fontColor('#E6EDF3').fontWeight(FontWeight.SemiBold)
            Text('回显任务负载，用于验证跨端派工闭环').fontSize(11).fontColor('#9AA7B8')
          }.layoutWeight(1).alignItems(HorizontalAlign.Start)
          Toggle({ type: ToggleType.Switch, isOn: this.echoOn })
            .onChange((isOn: boolean) => { this.echoOn = isOn; })
        }.width('100%').padding(10).backgroundColor('#0B1322').borderRadius(11)
        Row() {
          Column({ space: 2 }) {
            Text('harmony.bridge').fontSize(12.5).fontColor('#E6EDF3').fontWeight(FontWeight.SemiBold)
            Text('经网关只读沙箱调用 Codex/OpenCode 等开源智能体').fontSize(11).fontColor('#9AA7B8')
          }.layoutWeight(1).alignItems(HorizontalAlign.Start)
          Toggle({ type: ToggleType.Switch, isOn: this.bridgeOn })
            .onChange((isOn: boolean) => { this.bridgeOn = isOn; })
        }.width('100%').padding(10).backgroundColor('#0B1322').borderRadius(11)
        Button('保存并连接').width('100%').height(44).fontSize(14).fontWeight(FontWeight.Bold)
          .fontColor('#FFFFFF').backgroundColor('#2563EB').borderRadius(12)
          .onClick(() => { this.saveConfig(); })
      }.width('100%').alignItems(HorizontalAlign.Start)
    }
  }

  @Builder OverviewPage() {
    Column({ space: 12 }) {
      this.HeroCard()
      if (this.message.length > 0) {
        Text(this.message).fontSize(12).fontColor('#D9E5F5').lineHeight(18)
          .width('100%').padding({ left: 12, right: 12, top: 9, bottom: 9 })
          .backgroundColor('#14243D').borderRadius(12).border({ width: 1, color: '#284468' })
      }
      if (this.config === null) {
        this.PairForm()
      }
      this.DiscoveryCard()
      this.NativeDistributedCard()
      this.DistributedCardsCard()
      this.BackgroundKeeperCard()
      if (!this.isWide) {
        this.MiniLogs()
      }
    }.width('100%')
  }

  @Builder NativeDistributedCard() {
    SectionCard({ title: '鸿蒙分布式组网（软总线）', subtitle: '读取系统可信组网设备并建立双向软总线控制会话；任务派发仍以 TSG 网关协作面为唯一事实源，不把系统组网结果伪造为网关签名卡。' }) {
      Column({ space: 8 }) {
        Button(this.nativeBusy ? '正在请求授权…' : '授权并刷新可信设备')
          .width('100%').height(40).fontSize(13).fontColor('#E6EDF3').backgroundColor('#1B2B47')
          .borderRadius(11).enabled(!this.nativeBusy)
          .onClick(() => { this.refreshNativePeers(); })
        Text(this.nativeNote).fontSize(11.5).fontColor('#9AA7B8').lineHeight(18)
        if (this.nativePeers.length === 0 && !this.nativeBusy) {
          Text('提示：需 API 18+ 与用户授权；软总线会话（abilityConnectionManager）仅承载非敏感控制文本，不下发 tsgcol_ 令牌或私钥。')
            .fontSize(11).fontColor('#6E7F96').lineHeight(17)
        }
        ForEach(this.nativePeers, (peer: DistributedPeer) => {
          Row({ space: 8 }) {
            Column({ space: 2 }) {
              Text(peer.deviceName).fontSize(12.5).fontColor('#E6EDF3').fontWeight(FontWeight.SemiBold)
              Text('networkId ' + peer.networkId).fontSize(11).fontColor('#9AA7B8')
                .maxLines(1).textOverflow({ overflow: TextOverflow.Ellipsis })
            }.layoutWeight(1).alignItems(HorizontalAlign.Start)
            Button(this.softBusBusy ? '连接中…' : '建立会话')
              .fontSize(11).height(32).fontColor('#58A6FF').backgroundColor('#172746')
              .borderRadius(9).enabled(!this.softBusBusy && !this.softBusConnected)
              .onClick(() => { this.connectPeer(peer); })
          }.width('100%').padding(10).backgroundColor('#0B1322').borderRadius(11)
        }, (peer: DistributedPeer) => peer.networkId)
        if (this.softBusConnected) {
          Text('软总线会话 #' + this.softBusSession + ' 已连接（双向接收/发送）')
            .fontSize(11.5).fontColor('#3FB950').width('100%')
          TextInput({ text: this.controlText })
            .height(40).fontSize(12).fontColor('#E6EDF3').backgroundColor('#0B1322')
            .borderRadius(10).border({ width: 1, color: '#24354F' })
            .onChange((value: string) => { this.controlText = value; })
          Row({ space: 8 }) {
            Button('发送非敏感控制文本').layoutWeight(1).height(36).fontSize(12)
              .fontColor('#FFFFFF').backgroundColor('#2563EB').borderRadius(10)
              .onClick(() => { this.sendControlText(); })
            Button('断开').height(36).fontSize(12).fontColor('#F85149').backgroundColor('#2A1416')
              .borderRadius(10).onClick(() => { this.disconnectSoftBus(); })
          }.width('100%')
        }
        Text(this.softBusNote).fontSize(11.5).fontColor('#9AA7B8').lineHeight(18).width('100%')
        if (this.softBusLogs.length > 0) {
          Text('软总线控制面日志（最多 30 条，拒绝并屏蔽令牌/私钥片段）')
            .fontSize(11).fontColor('#6E7F96').width('100%')
          ForEach(this.softBusLogs.slice(0, 8), (line: string, index: number) => {
            Text(line).fontSize(10.5).fontColor('#8A9BB2').lineHeight(16).width('100%')
          }, (line: string, index: number) => index + line)
        }
      }.width('100%').alignItems(HorizontalAlign.Start)
    }
  }

  @Builder DistributedCardsCard() {
    SectionCard({ title: '分布式节点名片（KVStore）', subtitle: '通过鸿蒙分布式键值数据库在可信设备间同步非敏感节点名片；仅白名单字段，不含令牌、网关地址或任务正文。' }) {
      Column({ space: 8 }) {
        Button('刷新节点名片').width('100%').height(38).fontSize(12.5).fontColor('#E6EDF3')
          .backgroundColor('#1B2B47').borderRadius(11)
          .onClick(() => { this.refreshCards(); })
        Text(this.cardNote).fontSize(11.5).fontColor('#9AA7B8').lineHeight(18).width('100%')
        if (this.nodeCards.length === 0) {
          Text('暂无同步节点名片。先授权并刷新可信设备，本机会自动写入并 PUSH_PULL 同步。')
            .fontSize(11.5).fontColor('#6E7F96').lineHeight(17).width('100%')
        }
        ForEach(this.nodeCards, (card: NodeCard) => {
          Column({ space: 2 }) {
            Text(card.name + ' · ' + card.role + ' · ' + card.protocol)
              .fontSize(12.5).fontColor('#E6EDF3').fontWeight(FontWeight.SemiBold)
            Text('nodeId ' + card.nodeId + ' · 技能 ' + card.skills.join(' · '))
              .fontSize(11).fontColor('#9AA7B8')
            Text('更新时间 ' + new Date(card.updatedAt).toLocaleString() + ' · 来源 ' + card.source)
              .fontSize(10.5).fontColor('#6E7F96')
          }.width('100%').alignItems(HorizontalAlign.Start).padding(10)
          .backgroundColor('#0B1322').borderRadius(11)
        }, (card: NodeCard) => card.nodeId + card.updatedAt)
      }.width('100%').alignItems(HorizontalAlign.Start)
    }
  }

  @Builder BackgroundKeeperCard() {
    SectionCard({ title: '后台守护（鸿蒙长时任务）', subtitle: '仅手动开启后申请 dataTransfer 长时任务，通知栏会显示；切后台/锁屏时保持节点心跳与软总线控制面，停止节点时自动释放。' }) {
      Column({ space: 8 }) {
        Button(this.backgroundOn ? '关闭后台守护' : '开启后台守护')
          .width('100%').height(40).fontSize(13)
          .fontColor(this.backgroundOn ? '#F85149' : '#E6EDF3')
          .backgroundColor(this.backgroundOn ? '#2A1416' : '#1B2B47').borderRadius(11)
          .onClick(() => { this.toggleBackground(); })
        Text(this.backgroundNote).fontSize(11.5).fontColor('#9AA7B8').lineHeight(18).width('100%')
      }.width('100%').alignItems(HorizontalAlign.Start)
    }
  }

  @Builder DiscoveryCard() {
    SectionCard({ title: '局域网设备发现', subtitle: '监听 UDP 18891 的 TSG-DISCOVER/1 信标（只读展示，不伪造网关签名卡）；信任仍由网关管理面完成。' }) {
      Column({ space: 8 }) {
        Button(this.scanning ? '监听中（约 4 秒）…' : '扫描附近网关')
          .width('100%').height(40).fontSize(13).fontColor('#E6EDF3').backgroundColor('#1B2B47')
          .borderRadius(11).enabled(!this.scanning)
          .onClick(() => { this.scanBeacons(); })
        if (this.beacons.length === 0 && !this.scanning) {
          Text('尚未发现节点。可先扫描，或直接在上方手填网关地址。').fontSize(12).fontColor('#9AA7B8').lineHeight(18)
        }
        ForEach(this.beacons, (b: BeaconInfo) => {
          Row() {
            Column({ space: 2 }) {
              Text(b.nodeId + ' · ' + b.agentId).fontSize(12.5).fontColor('#E6EDF3').fontWeight(FontWeight.SemiBold)
              Text(b.endpoint + ' · 来源 ' + b.address + ' · level ' + b.level).fontSize(11).fontColor('#9AA7B8')
            }.layoutWeight(1).alignItems(HorizontalAlign.Start)
            Button('填入地址').fontSize(11).height(32).fontColor('#58A6FF').backgroundColor('#172746')
              .borderRadius(9).onClick(() => {
                this.url = b.endpoint;
                this.message = '已填入 ' + b.endpoint + '，请补全客户端令牌后保存并连接';
                this.setTab(0);
              })
          }.width('100%').padding(10).backgroundColor('#0B1322').borderRadius(11)
        }, (b: BeaconInfo) => b.nodeId + b.endpoint)
      }.width('100%').alignItems(HorizontalAlign.Start)
    }
  }

  @Builder MiniLogs() {
    SectionCard({ title: '运行日志', subtitle: '最近 12 条，仅保存在本机内存；不含令牌与请求头。' }) {
      Column({ space: 4 }) {
        if (this.runtime.logs.length === 0) {
          Text('暂无日志。').fontSize(12).fontColor('#9AA7B8')
        }
        ForEach(this.runtime.logs.slice(0, 12), (line: string, index: number) => {
          Text(line).fontSize(11).fontColor('#8A9BB2').lineHeight(17)
        }, (line: string, index: number) => index + line)
      }.width('100%').alignItems(HorizontalAlign.Start)
    }
  }

  @Builder TasksPage() {
    Column({ space: 12 }) {
      SectionCard({ title: '协作收件箱', subtitle: '仅展示网关发给本客户端的任务；心跳、领取、回执全部走 /api/collab/client/*。右键任务可复制 ID/结果或刷新。' }) {
        Column({ space: 9 }) {
          Row({ space: 8 }) {
            Button(this.busy ? '同步中…' : '立即同步收件箱（F5）')
              .layoutWeight(1).height(40).fontSize(13).fontColor('#E6EDF3').backgroundColor('#1B2B47')
              .borderRadius(11).enabled(this.config !== null && !this.busy)
              .onClick(() => { this.syncNow(); })
          }.width('100%')
          if (this.runtime.tasks.length === 0) {
            Text('收件箱为空。先在网关「关键点与画布 → 跨客户端智能体协作」登记本设备并派发任务。')
              .fontSize(12.5).fontColor('#9AA7B8').lineHeight(19)
          }
          ForEach(this.runtime.tasks, (task: TaskSummary) => {
            this.TaskCard(task)
          }, (task: TaskSummary) => task.id)
        }.width('100%').alignItems(HorizontalAlign.Start)
      }
      if (this.message.length > 0) {
        Text(this.message).fontSize(12).fontColor('#D9E5F5').lineHeight(18)
          .width('100%').padding(10).backgroundColor('#14243D').borderRadius(12)
      }
      if (!this.isWide) {
        this.MiniLogs()
      }
    }.width('100%')
  }

  @Builder TaskCard(task: TaskSummary) {
    Column({ space: 4 }) {
      Row() {
        Text(task.skill).fontSize(12.5).fontColor('#E6EDF3').fontWeight(FontWeight.SemiBold).layoutWeight(1)
        Text(task.status).fontSize(10.5).fontColor(this.taskColor(task.status))
          .backgroundColor('#0A1424').borderRadius(8).padding({ left: 7, right: 7, top: 2, bottom: 2 })
      }.width('100%')
      Text(task.id + ' · ' + task.from + ' → ' + task.to).fontSize(11).fontColor('#8A9BB2')
      if (task.intent.length > 0) {
        Text(task.intent).fontSize(12.5).fontColor('#E6EDF3').lineHeight(18)
      }
      if (task.payload.length > 0) {
        Text(task.payload.substring(0, 180)).fontSize(11.5).fontColor('#9AA7B8').lineHeight(17)
      }
    }
    .width('100%').alignItems(HorizontalAlign.Start).padding(11)
    .backgroundColor(this.selectedTaskId === task.id ? '#15294A' : '#0B1322')
    .borderRadius(13).border({ width: 1, color: '#1E2D47' })
    .onClick(() => {
      this.selectedTaskId = task.id;
      AppStorage.setOrCreate<string>('tsg_current_task_id', task.id);
    })
    .onMouse((event: MouseEvent) => {
      if (event.button === MouseButton.Right) {
        this.menuTaskId = task.id;
      }
    })
    .bindContextMenu(this.TaskContextMenu, ResponseType.RightClick)
  }

  @Builder TaskContextMenu() {
    Menu() {
      MenuItem({ content: '复制任务 ID' })
        .onClick(() => { this.copyText(this.menuTaskId); })
      MenuItem({ content: '复制任务 JSON' })
        .onClick(() => {
          let payload = '';
          for (let i = 0; i < this.runtime.tasks.length; i++) {
            if (this.runtime.tasks[i].id === this.menuTaskId) {
              payload = JSON.stringify(this.runtime.tasks[i]);
            }
          }
          this.copyText(payload.length > 0 ? payload : this.menuTaskId);
        })
      MenuItem({ content: '刷新收件箱' })
        .onClick(() => { this.syncNow(); })
    }
  }

  @Builder SettingsPage() {
    Column({ space: 12 }) {
      this.PairForm()
      SectionCard({ title: '协议与边界', subtitle: '这是设备组网里的伴随节点，不是第二个网关。' }) {
        Text('· 接入：/api/collab/client/heartbeat → inbox → claim → result\n' +
          '· 发现：UDP 18891 监听 TSG-DISCOVER/1，不广播签名卡；信任由网关管理面完成\n' +
          '· 安全：客户端令牌优先写入 Asset Store Kit；旧 Preferences 明文令牌读取时自动迁移，界面与日志只显示掩码令牌\n' +
          '· 令牌存储状态：' + this.tokenStorageNote + '\n' +
          '· 明文 HTTP 仅允许本机/局域网，公网必须 HTTPS\n' +
          '· 鸿蒙电脑走 2in1 自由窗口 + 响应式三栏 + 键鼠交互；手机走底部 Tabs，应用接续仅带页签与任务 ID\n' +
          '· 原生分布式：Device Manager 读取可信组网设备；abilityConnectionManager 双向控制面仅承载 ≤2048 字符非敏感文本并拒绝令牌/私钥片段\n' +
          '· 分布式 KVStore 只同步白名单节点名片；长时任务仅在用户手动开启后运行并在停止节点时释放\n' +
          '· Go 核心（mobile/ohos-core-go）先作为可替换模块验证，真机门禁通过后才替换 ArkTS 核心')
          .fontSize(12).fontColor('#9AA7B8').lineHeight(20)
      }
      SectionCard({ title: '本机凭证', subtitle: '清除后需在网关重新生成 tsgcol_ 令牌；离线回执队列也会一并清除。' }) {
        Column({ space: 8 }) {
          Button('停止节点轮询').width('100%').height(40).fontSize(13).fontColor('#E6EDF3')
            .backgroundColor('#1B2B47').borderRadius(11)
            .onClick(() => { this.stopNode(); })
          Button('清除本机配置并停止').width('100%').height(40).fontSize(13).fontColor('#F85149')
            .backgroundColor('#2A1416').borderRadius(11)
            .onClick(() => { this.clearNode(); })
        }.width('100%')
      }
    }.width('100%')
  }

  build() {
    Column() {
      this.TopBar()
      if (this.isWide) {
        Row() {
          this.NavRail()
          Scroll() {
            Column() {
              this.PageBody()
            }.width('100%').padding(20)
          }.layoutWeight(1).scrollBar(BarState.Off)
          this.SidePanel()
        }.layoutWeight(1).width('100%')
      } else {
        Scroll() {
          Column() {
            this.PageBody()
          }.width('100%').padding(16)
        }.layoutWeight(1).scrollBar(BarState.Off)
        this.BottomTabs()
      }
    }
    .width('100%').height('100%').backgroundColor('#070B14')
    .onAreaChange((oldValue: Area, newValue: Area) => {
      const width = parseFloat(newValue.width.toString());
      if (!isNaN(width)) {
        this.isWide = width >= 840;
      }
    })
    .focusable(true)
    .defaultFocus(true)
    .onKeyEvent((event: KeyEvent) => {
      if (event.type !== KeyType.Down) {
        return;
      }
      if (event.keyCode === KeyCode.KEYCODE_F5) {
        this.syncNow();
      } else if (event.keyCode === KeyCode.KEYCODE_1) {
        this.setTab(0);
      } else if (event.keyCode === KeyCode.KEYCODE_2) {
        this.setTab(1);
      } else if (event.keyCode === KeyCode.KEYCODE_3) {
        this.setTab(2);
      }
    })
  }
}