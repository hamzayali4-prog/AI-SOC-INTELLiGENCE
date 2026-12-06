import React, { useEffect, useState } from 'react';
import {
  Activity,
  AlertOctagon,
  BarChart3,
  Bell,
  BookOpen,
  Bot,
  Cpu,
  FileSearch,
  FolderKanban,
  LayoutDashboard,
  LogOut,
  MailWarning,
  Menu,
  Moon,
  Network,
  Plug,
  Radar,
  ScrollText,
  Search,
  Settings,
  Shield,
  ShieldAlert,
  Sun,
  TerminalSquare,
  Users,
  X,
} from 'lucide-react';
import { AuthGate } from './components/AuthGate';
import { apiFetch, getAuthToken, setActiveOrgHeader, setAuthToken } from './lib/api';
import { OverviewDashboard, SecurityMonitoringModule } from './modules/OverviewModule';
import { IncidentManagementModule, LiveAlertsModule } from './modules/AlertsIncidentsModule';
import { AiCopilotModule, ThreatIntelligenceModule } from './modules/CopilotIntelModule';
import {
  IntrusionDetectionModule,
  MalwareAnalysisModule,
  NetworkAnalyticsModule,
  PhishingDetectionModule,
} from './modules/DetectionAnalysisModule';
import {
  AuditLogsModule,
  KnowledgeBaseModule,
  LogIntelligenceModule,
  ReportsModule,
  SiemIntegrationsModule,
  SystemSettingsModule,
  UserManagementModule,
  VulnerabilityModule,
} from './modules/GovernanceOpsModule';
import type { AlertRecord, AuthUser, NavModuleId, Organization, ResponseWorkflow } from './types/soc';

interface NavGroup {
  label: string;
  items: Array<{ id: NavModuleId; label: string; icon: React.ComponentType<{ className?: string }> }>;
}

const NAV_GROUPS: NavGroup[] = [
  {
    label: 'Security Operations',
    items: [
      { id: 'overview', label: 'Overview Dashboard', icon: LayoutDashboard },
      { id: 'monitoring', label: 'Security Monitoring', icon: Activity },
      { id: 'alerts', label: 'Live Alerts', icon: AlertOctagon },
      { id: 'incidents', label: 'Incident Management', icon: FolderKanban },
      { id: 'copilot', label: 'AI SOC Copilot', icon: Bot },
    ],
  },
  {
    label: 'Detection & Analysis',
    items: [
      { id: 'threat-intel', label: 'Threat Intelligence', icon: Radar },
      { id: 'network', label: 'Network Analytics', icon: Network },
      { id: 'ids', label: 'Intrusion Detection', icon: Cpu },
      { id: 'phishing', label: 'Phishing Detection', icon: MailWarning },
      { id: 'malware', label: 'Malware Analysis', icon: FileSearch },
      { id: 'vulnerabilities', label: 'Vulnerability Management', icon: ShieldAlert },
      { id: 'logs', label: 'Log Intelligence', icon: TerminalSquare },
    ],
  },
  {
    label: 'Platform & Governance',
    items: [
      { id: 'integrations', label: 'SIEM Integrations', icon: Plug },
      { id: 'reports', label: 'Reports & Analytics', icon: BarChart3 },
      { id: 'knowledge', label: 'Knowledge Base', icon: BookOpen },
      { id: 'users', label: 'User Management', icon: Users },
      { id: 'audit', label: 'Audit Logs', icon: ScrollText },
      { id: 'settings', label: 'System Settings', icon: Settings },
    ],
  },
];

export default function App() {
  const [user, setUser] = useState<AuthUser | null>(null);
  const [organizations, setOrganizations] = useState<Organization[]>([]);
  const [activeOrgId, setActiveOrgId] = useState<string>('');
  const [activeNav, setActiveNav] = useState<NavModuleId>('overview');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [darkMode, setDarkMode] = useState(true);
  const [wsConnected, setWsConnected] = useState(false);
  const [wsSignal, setWsSignal] = useState(0);
  const [globalSearch, setGlobalSearch] = useState('');
  const [notifOpen, setNotifOpen] = useState(false);
  const [pendingWorkflows, setPendingWorkflows] = useState<ResponseWorkflow[]>([]);
  const [criticalAlerts, setCriticalAlerts] = useState<AlertRecord[]>([]);

  useEffect(() => {
    const root = document.documentElement;
    if (darkMode) root.classList.add('dark');
    else root.classList.remove('dark');
  }, [darkMode]);

  useEffect(() => {
    if (!user || !activeOrgId) return;
    const token = getAuthToken();
    if (!token) return;

    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const wsUrl = `${proto}//${window.location.host}/ws?token=${encodeURIComponent(token)}&orgId=${encodeURIComponent(activeOrgId)}`;
    const ws = new WebSocket(wsUrl);

    ws.onopen = () => setWsConnected(true);
    ws.onclose = () => setWsConnected(false);
    ws.onmessage = () => {
      setWsSignal((n) => n + 1);
    };

    return () => {
      ws.close();
    };
  }, [user, activeOrgId]);

  useEffect(() => {
    if (!user) return;
    Promise.all([
      apiFetch<{ workflows: ResponseWorkflow[] }>('/workflows'),
      apiFetch<{ alerts: AlertRecord[] }>('/alerts?severity=critical'),
    ])
      .then(([wf, al]) => {
        setPendingWorkflows(wf.workflows.filter((w) => w.status === 'pending_approval'));
        setCriticalAlerts(al.alerts.filter((a) => a.status !== 'resolved'));
      })
      .catch(() => {});
  }, [user, activeOrgId, wsSignal]);

  function handleAuthenticated(authUser: AuthUser, orgs: Organization[]) {
    setUser(authUser);
    setOrganizations(orgs);
    setActiveOrgId(authUser.orgId);
    setActiveOrgHeader(authUser.orgId);
  }

  function handleOrgChange(nextOrg: string) {
    setActiveOrgId(nextOrg);
    setActiveOrgHeader(nextOrg);
    setWsSignal((n) => n + 1);
  }

  function handleSignOut() {
    setAuthToken(null);
    setActiveOrgHeader(null);
    setUser(null);
    setWsConnected(false);
  }

  function handleGlobalSearchSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!globalSearch.trim()) return;
    setActiveNav('logs');
  }

  if (!user) {
    return <AuthGate onAuthenticated={handleAuthenticated} />;
  }

  const notificationCount = pendingWorkflows.length + criticalAlerts.length;
  const activeNavLabel =
    NAV_GROUPS.flatMap((g) => g.items).find((i) => i.id === activeNav)?.label || 'Overview Dashboard';

  return (
    <div className="min-h-screen bg-slate-50 dark:bg-[#070D19] text-slate-900 dark:text-slate-100 flex">
      {/* Mobile Sidebar Backdrop */}
      {mobileMenuOpen && (
        <div
          onClick={() => setMobileMenuOpen(false)}
          className="fixed inset-0 z-40 bg-black/60 lg:hidden"
        />
      )}

      {/* Sidebar */}
      <aside
        className={`fixed inset-y-0 left-0 z-50 w-64 bg-white dark:bg-[#091120] border-r border-slate-200 dark:border-slate-800/90 flex flex-col transition-transform duration-200 lg:static lg:translate-x-0 ${
          mobileMenuOpen ? 'translate-x-0' : '-translate-x-full'
        } no-print`}
      >
        <div className="h-16 px-5 flex items-center justify-between border-b border-slate-200 dark:border-slate-800/90 shrink-0">
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="w-8 h-8 rounded-lg bg-cyan-500/15 border border-cyan-500/30 flex items-center justify-center text-cyan-500 shrink-0">
              <Shield className="w-4 h-4" />
            </div>
            <div className="min-w-0">
              <div className="font-display font-semibold text-sm tracking-tight text-slate-900 dark:text-white truncate">
                AI SOC INTELLIGENCE
              </div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">On-Premises SOC</div>
            </div>
          </div>
          <button
            onClick={() => setMobileMenuOpen(false)}
            className="lg:hidden p-1.5 text-slate-500 hover:text-slate-700 cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-5">
          {NAV_GROUPS.map((group) => (
            <div key={group.label}>
              <div className="px-3 mb-1.5 text-[11px] font-semibold text-slate-500 dark:text-slate-400">
                {group.label}
              </div>
              <div className="space-y-0.5">
                {group.items.map((item) => {
                  const Icon = item.icon;
                  const active = activeNav === item.id;
                  return (
                    <button
                      key={item.id}
                      onClick={() => {
                        setActiveNav(item.id);
                        setMobileMenuOpen(false);
                      }}
                      className={`w-full flex items-center gap-2.5 px-3 py-2 text-xs font-medium rounded-lg transition-colors cursor-pointer whitespace-nowrap ${
                        active
                          ? 'bg-cyan-600/12 text-cyan-700 dark:bg-cyan-500/15 dark:text-cyan-300'
                          : 'text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800/60 hover:text-slate-900 dark:hover:text-white'
                      }`}
                    >
                      <Icon className="w-4 h-4 shrink-0" />
                      <span className="truncate">{item.label}</span>
                    </button>
                  );
                })}
              </div>
            </div>
          ))}
        </nav>

        <div className="p-4 border-t border-slate-200 dark:border-slate-800/90 text-xs">
          <div className="flex items-center justify-between text-slate-600 dark:text-slate-300">
            <span>Telemetry Stream</span>
            <span className={`font-mono ${wsConnected ? 'text-emerald-600 dark:text-emerald-400' : 'text-amber-500'}`}>
              {wsConnected ? 'WS Connected' : 'Reconnecting'}
            </span>
          </div>
        </div>
      </aside>

      {/* Main Content Shell */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Top Workspace Bar */}
        <header className="h-16 px-4 lg:px-6 bg-white dark:bg-[#091120] border-b border-slate-200 dark:border-slate-800/90 flex items-center justify-between gap-4 shrink-0 no-print">
          <div className="flex items-center gap-3 min-w-0">
            <button
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Open navigation"
              className="lg:hidden p-2 rounded-lg border border-slate-200 dark:border-slate-700 cursor-pointer"
            >
              <Menu className="w-4 h-4" />
            </button>
            <div className="text-xs text-slate-500 dark:text-slate-400 hidden sm:flex items-center gap-1.5 whitespace-nowrap">
              <span>AI SOC</span>
              <span>/</span>
              <span className="font-medium text-slate-900 dark:text-slate-100">{activeNavLabel}</span>
            </div>
          </div>

          <form onSubmit={handleGlobalSearchSubmit} className="hidden md:block flex-1 max-w-sm">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-2.5" />
              <input
                value={globalSearch}
                onChange={(e) => setGlobalSearch(e.target.value)}
                placeholder="Search logs, IPs, hosts, Event IDs..."
                className="w-full pl-8 pr-3 py-1.5 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900"
              />
            </div>
          </form>

          <div className="flex items-center gap-2.5 shrink-0">
            {/* Organization Tenant Selector */}
            <select
              aria-label="Active organization"
              value={activeOrgId}
              onChange={(e) => handleOrgChange(e.target.value)}
              disabled={!user.permissions.includes('orgs:switch')}
              className="px-2.5 py-1.5 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 max-w-[180px] truncate"
            >
              {organizations.map((org) => (
                <option key={org.id} value={org.id}>
                  {org.name}
                </option>
              ))}
            </select>

            {/* Notifications Popover */}
            <div className="relative">
              <button
                onClick={() => setNotifOpen((o) => !o)}
                aria-label="Notifications"
                className="p-2 rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 relative cursor-pointer"
              >
                <Bell className="w-4 h-4" />
                {notificationCount > 0 && (
                  <span className="absolute -top-1 -right-1 px-1 min-w-[16px] h-4 rounded bg-red-600 text-white text-[10px] font-mono flex items-center justify-center">
                    {notificationCount}
                  </span>
                )}
              </button>

              {notifOpen && (
                <div className="absolute right-0 mt-2 w-80 rounded-xl bg-white dark:bg-[#0D1627] border border-slate-200 dark:border-slate-800 shadow-xl p-3 z-50 space-y-2 text-xs">
                  <div className="font-semibold text-slate-900 dark:text-slate-100">Active SOC Queue</div>
                  {pendingWorkflows.map((wf) => (
                    <button
                      key={wf.id}
                      onClick={() => {
                        setNotifOpen(false);
                        setActiveNav('alerts');
                      }}
                      className="w-full text-left p-2 rounded-lg bg-amber-50/70 dark:bg-amber-950/30 border border-amber-200 dark:border-amber-800/60 cursor-pointer"
                    >
                      <div className="font-medium text-amber-900 dark:text-amber-200">
                        Approval Pending: {wf.action_type.replace(/_/g, ' ')}
                      </div>
                      <div className="text-[11px] font-mono text-slate-500">{wf.target}</div>
                    </button>
                  ))}
                  {criticalAlerts.map((al) => (
                    <button
                      key={al.id}
                      onClick={() => {
                        setNotifOpen(false);
                        setActiveNav('alerts');
                      }}
                      className="w-full text-left p-2 rounded-lg bg-red-50/70 dark:bg-red-950/30 border border-red-200 dark:border-red-800/60 cursor-pointer"
                    >
                      <div className="font-medium text-red-900 dark:text-red-200">Critical: {al.title}</div>
                      <div className="text-[11px] font-mono text-slate-500">{al.affected_host}</div>
                    </button>
                  ))}
                  {notificationCount === 0 && <div className="text-slate-500 py-2">No pending approvals or critical alerts.</div>}
                </div>
              )}
            </div>

            {/* Light/Dark Theme Switch */}
            <button
              onClick={() => setDarkMode((d) => !d)}
              aria-label="Toggle color theme"
              className="p-2 rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
            >
              {darkMode ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
            </button>

            {/* User Profile + Sign Out */}
            <div className="hidden sm:flex items-center gap-2 pl-2 border-l border-slate-200 dark:border-slate-800">
              <div className="text-right">
                <div className="text-xs font-medium text-slate-900 dark:text-slate-100 leading-tight">{user.fullName}</div>
                <div className="text-[11px] text-slate-500 leading-tight">{user.roleName}</div>
              </div>
              <button
                onClick={handleSignOut}
                title="Sign out"
                className="p-2 rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-600 dark:text-slate-300 cursor-pointer"
              >
                <LogOut className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>
        </header>

        {/* Active Module Viewport */}
        <main className="flex-1 p-4 lg:p-6 max-w-[1600px] w-full mx-auto">
          {activeNav === 'overview' && <OverviewDashboard onNavigate={setActiveNav} wsSignal={wsSignal} />}
          {activeNav === 'monitoring' && <SecurityMonitoringModule wsSignal={wsSignal} />}
          {activeNav === 'alerts' && <LiveAlertsModule user={user} wsSignal={wsSignal} />}
          {activeNav === 'incidents' && <IncidentManagementModule wsSignal={wsSignal} />}
          {activeNav === 'copilot' && <AiCopilotModule />}
          {activeNav === 'threat-intel' && <ThreatIntelligenceModule />}
          {activeNav === 'network' && <NetworkAnalyticsModule />}
          {activeNav === 'ids' && <IntrusionDetectionModule />}
          {activeNav === 'phishing' && <PhishingDetectionModule />}
          {activeNav === 'malware' && <MalwareAnalysisModule />}
          {activeNav === 'vulnerabilities' && <VulnerabilityModule />}
          {activeNav === 'logs' && <LogIntelligenceModule />}
          {activeNav === 'integrations' && <SiemIntegrationsModule />}
          {activeNav === 'reports' && <ReportsModule />}
          {activeNav === 'knowledge' && <KnowledgeBaseModule />}
          {activeNav === 'users' && <UserManagementModule currentUser={user} />}
          {activeNav === 'audit' && <AuditLogsModule />}
          {activeNav === 'settings' && <SystemSettingsModule currentUser={user} />}
        </main>
      </div>
    </div>
  );
}
