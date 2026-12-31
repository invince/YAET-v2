import {BehaviorSubject, of} from 'rxjs';
import {TestBed} from '@angular/core/testing';
import {BottomToolbarComponent} from './bottom-toolbar.component';
import {AiChatService} from '../../services/ai-chat.service';
import {SettingStorageService} from '../../services/setting-storage.service';
import {SshMetrics, SshMetricsService} from '../../services/ssh-metrics.service';
import {TabService} from '../../services/tab.service';

describe('BottomToolbarComponent SSH metrics', () => {
  const metrics$ = new BehaviorSubject<SshMetrics | null>(null);

  beforeEach(() => {
    metrics$.next(null);
    TestBed.configureTestingModule({
      imports: [BottomToolbarComponent],
      providers: [
        {
          provide: TabService,
          useValue: {
            splitMode: false,
            splitDirection: 'vertical',
            splitRatio: 50,
            toggleSplit: () => {},
          },
        },
        {
          provide: AiChatService,
          useValue: {isOpen$: of(false), running$: of(false), toggle: () => {}},
        },
        {
          provide: SettingStorageService,
          useValue: {settings: {ai: {}}},
        },
        {
          provide: SshMetricsService,
          useValue: {metrics$: metrics$.asObservable()},
        },
      ],
    });
  });

  it('renders the metric row only when a sample is available', () => {
    const fixture = TestBed.createComponent(BottomToolbarComponent);
    fixture.detectChanges();
    expect(fixture.nativeElement.querySelector('.ssh-metrics')).toBeNull();

    metrics$.next({cpu: 42.4, mem: 75, disk: 90});
    fixture.detectChanges();
    const row = fixture.nativeElement.querySelector('.ssh-metrics') as HTMLElement;
    expect(row).not.toBeNull();
    expect(row.textContent).toContain('CPU');
    expect(row.textContent).toContain('42%');
    expect(row.textContent).toContain('75%');
    expect(row.textContent).toContain('90%');
    const spans = Array.from(row.querySelectorAll('.metric')) as HTMLElement[];
    expect(spans[0].classList).not.toContain('warn');
    expect(spans[1].classList).toContain('warn');
    expect(spans[2].classList).toContain('crit');
  });

  it('formats missing values as em dash and applies threshold classes', () => {
    const fixture = TestBed.createComponent(BottomToolbarComponent);
    const component = fixture.componentInstance;
    expect(component.formatMetric(null)).toBe('—');
    expect(component.formatMetric(69.4)).toBe('69%');
    expect(component.metricLevel(null)).toBe('ok');
    expect(component.metricLevel(69.9)).toBe('ok');
    expect(component.metricLevel(70)).toBe('warn');
    expect(component.metricLevel(89.9)).toBe('warn');
    expect(component.metricLevel(90)).toBe('crit');
  });
});
