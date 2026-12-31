import {SshMetrics, SshMetricsService} from './ssh-metrics.service';

describe('SshMetricsService', () => {
  let invoke: jasmine.Spy;
  let tab: { getSelectedTab: jasmine.Spy; connected: jasmine.Spy };
  let setting: { settings: { ui: { showSshMetrics: boolean } } };

  function sshTab(id = 't1') {
    return {id, connected: false, session: {profileType: 'SSH_TERMINAL'}};
  }

  async function flush() {
    for (let i = 0; i < 6; i++) {
      await Promise.resolve();
    }
  }

  beforeEach(() => {
    jasmine.clock().install();
    invoke = jasmine.createSpy('invoke');
    (window as any).electronAPI = {invoke};
    tab = {
      getSelectedTab: jasmine.createSpy('getSelectedTab').and.returnValue(sshTab()),
      connected: jasmine.createSpy('connected'),
    };
    setting = {settings: {ui: {showSshMetrics: true}}};
  });

  afterEach(() => {
    jasmine.clock().uninstall();
    delete (window as any).electronAPI;
  });

  it('polls the selected SSH tab only when enabled, emits metrics and heals liveness', async () => {
    const metrics: SshMetrics = {cpu: 12.5, mem: 40, disk: 55};
    invoke.and.callFake(async () => ({ok: true, metrics}));
    const service = new SshMetricsService(tab as never, setting as never);
    let latest: SshMetrics | null | undefined;
    service.metrics$.subscribe((v) => { latest = v; });

    jasmine.clock().tick(3000);
    await flush();

    expect(invoke).toHaveBeenCalledWith('session.metrics.ssh', {id: 't1'});
    expect(latest).toEqual(metrics);
    expect(tab.connected).toHaveBeenCalledWith('t1');
  });

  it('stays hidden and silent when the setting is disabled or the tab is not SSH', async () => {
    setting.settings.ui.showSshMetrics = false;
    const service = new SshMetricsService(tab as never, setting as never);
    let latest: SshMetrics | null | undefined;
    service.metrics$.subscribe((v) => { latest = v; });
    jasmine.clock().tick(3000);
    await flush();
    expect(invoke).not.toHaveBeenCalled();
    expect(latest).toBeNull();

    setting.settings.ui.showSshMetrics = true;
    tab.getSelectedTab.and.returnValue({id: 'r1', session: {profileType: 'VNC_REMOTE_DESKTOP'}});
    jasmine.clock().tick(3000);
    await flush();
    expect(invoke).not.toHaveBeenCalled();
    expect(latest).toBeNull();
  });

  it('clears metrics on an ok:false reply or invoke failure', async () => {
    invoke.and.callFake(async () => ({ok: false}));
    const service = new SshMetricsService(tab as never, setting as never);
    const seen: Array<SshMetrics | null> = [];
    service.metrics$.subscribe((v) => { seen.push(v); });
    jasmine.clock().tick(3000);
    await flush();
    expect(seen[seen.length - 1]).toBeNull();
    expect(tab.connected).not.toHaveBeenCalled();

    invoke.and.callFake(async () => { throw new Error('gone'); });
    jasmine.clock().tick(3000);
    await flush();
    expect(seen[seen.length - 1]).toBeNull();
  });

  it('does not stack polls while a request is in flight', async () => {
    let resolve!: (v: unknown) => void;
    invoke.and.callFake(() => new Promise((r) => { resolve = r; }));
    const service = new SshMetricsService(tab as never, setting as never);
    let latest: SshMetrics | null | undefined;
    service.metrics$.subscribe((v) => { latest = v; });

    jasmine.clock().tick(3000);
    await flush();
    jasmine.clock().tick(3000);
    await flush();
    expect(invoke).toHaveBeenCalledTimes(1);

    resolve({ok: true, metrics: {cpu: 1, mem: 2, disk: 3}});
    await flush();
    expect(latest).toEqual({cpu: 1, mem: 2, disk: 3});
  });

  it('ignores a response that arrives after the selected tab changed', async () => {
    let resolve!: (v: unknown) => void;
    invoke.and.callFake(() => new Promise((r) => { resolve = r; }));
    const service = new SshMetricsService(tab as never, setting as never);
    let latest: SshMetrics | null | undefined;
    service.metrics$.subscribe((v) => { latest = v; });

    jasmine.clock().tick(3000);
    await flush();
    tab.getSelectedTab.and.returnValue(sshTab('t2'));
    jasmine.clock().tick(3000);
    await flush();
    // Second tab's poll is still in flight; resolve the first (stale) request.
    resolve({ok: true, metrics: {cpu: 99, mem: 99, disk: 99}});
    await flush();
    expect(latest).toBeNull();
  });
});
