import {
  Activity,
  AlertTriangle,
  BarChart3,
  Car,
  Cpu,
  Database,
  Gauge,
  History,
  KeyRound,
  LayoutDashboard,
  LogIn,
  LogOut,
  Menu,
  Play,
  RadioTower,
  RotateCcw,
  Router,
  Search,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Siren,
  Moon,
  Sun,
  UserPlus,
  X,
  Zap
} from "lucide-react";
import { Link, NavLink, Navigate, Route, Routes, useNavigate } from "react-router-dom";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Line,
  LineChart,
  Pie,
  PieChart,
  RadialBar,
  RadialBarChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis
} from "recharts";
import { useEffect, useMemo, useRef, useState } from "react";
import {
  attackDistribution,
  authVolume,
  eventLog,
  hardwareStatus,
  integrityIndicators,
  outcomeRatio,
  packetTimelineEvents,
  scenarios,
  telemetryTimeline
} from "./mockData";

const navItems = [
  { path: "/dashboard", label: "Dashboard", icon: LayoutDashboard },
  { path: "/monitoring", label: "Monitoring", icon: RadioTower },
  { path: "/simulation", label: "Simulation", icon: Zap },
  { path: "/analytics", label: "Analytics", icon: BarChart3 },
  { path: "/events", label: "Events", icon: History },
  { path: "/status", label: "System Status", icon: Cpu },
  { path: "/settings", label: "Settings", icon: Settings }
];

const componentIconMap = {
  "ESP32 Key Fob Unit": KeyRound,
  "ESP32 Vehicle Unit": Car,
  "Flask Backend": Router,
  "ML Detection Engine": Cpu,
  "Database Logging": Database,
  "Alert System": Siren
};

const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || "http://localhost:5000/api";
const AUTH_STORAGE_KEY = "pkes-auth-token";

const simulationModeOptions = [
  {
    value: "normal",
    label: "Normal Legitimate Communication",
    helper: "The vehicle sends a challenge, the key fob responds, and legitimate access is granted."
  },
  {
    value: "relay",
    label: "Relay Attack",
    helper: "Two attacker relay devices forward the challenge and key fob response across distance."
  },
  {
    value: "replay",
    label: "Replay Attack",
    helper: "An attacker captures an old valid key fob response and replays it later."
  }
];

const severityOptions = ["Low", "Medium", "High", "Critical"];
const speedOptions = [
  { value: "slow", label: "Slow", delay: 900 },
  { value: "normal", label: "Normal", delay: 520 },
  { value: "fast", label: "Fast", delay: 240 }
];

const fallbackSimulationState = {
  data: {
    vehicleStatus: "Locked",
    accessStatus: "Safe",
    currentEventType: "Idle",
    attackType: "None",
    riskScore: 8,
    lastActivity: "No simulation has been run yet.",
    securityStatus: "Safe",
    keyFobDistance: "Nearby",
    capturedSignal: "None",
    affectedRecord: ""
  },
  metrics: {
    totalSimulations: 0,
    normalEvents: 0,
    relayAttacks: 0,
    replayAttacks: 0,
    attacksSuccessful: 0,
    attacksBlocked: 0,
    currentRiskScore: 8,
    protectionStatus: "Ready"
  },
  latestResult: null,
  logs: []
};

const defaultSecuritySettings = {
  platformName: "PKES Secure",
  environmentName: "Production Demo",
  timeZone: "Asia/Karachi",
  language: "English",
  autoSave: true,
  protectionEnabled: true,
  detectionSensitivity: "High",
  relayDetection: true,
  replayDetection: true,
  distanceAnomaly: true,
  signalIntegrity: true,
  behavioralAnalysis: true,
  autoBlock: true,
  incidentReports: true,
  autoRiskScore: true,
  threatClassification: true,
  defaultSimulationSpeed: "Normal",
  defaultAttackType: "Relay Attack",
  animationSpeed: "Standard",
  autoResetSimulation: false,
  logRetention: "30 days",
  refreshInterval: "5 seconds",
  liveMonitoring: true,
  realTimeAnimation: true,
  dashboardAutoRefresh: true,
  inAppNotifications: true,
  emailNotifications: false,
  criticalOnly: true,
  allSecurityEvents: false,
  themeMode: "System",
  dashboardDensity: "Comfortable",
  animationLevel: "Standard",
  accentColor: "Blue"
};

const settingsSections = [
  ["General", Settings],
  ["Security", ShieldCheck],
  ["Protection Engine", Cpu],
  ["Simulation Settings", Play],
  ["Monitoring Preferences", RadioTower],
  ["Notifications", Siren],
  ["Appearance", Sun],
  ["Account", KeyRound]
];

function normalizeBackendLog(log) {
  return {
    timestamp: log.timestamp?.replace("T", " ").replace("Z", "") || "",
    sessionId: log.session_id,
    packetId: log.packet_id,
    event: log.event_type,
    attackType: log.attack_type,
    responseTime: log.response_time,
    packetInterval: log.packet_interval,
    rssi: log.rssi,
    failedAttempts: log.failed_attempts,
    signalVariance: log.signal_variance,
    threatScore: log.threat_score,
    confidence: log.confidence,
    severity: log.severity,
    status: log.status
  };
}

function mapAnalyticsTimeline(analytics) {
  const threat = analytics?.threat_score_trend || [];
  const latency = analytics?.response_time_trend || [];
  const rssi = analytics?.rssi_stability || [];
  const confidence = analytics?.detection_confidence_trend || [];

  return threat.map((item, index) => ({
    time: item.timestamp?.slice(11, 16) || `#${index + 1}`,
    threat: item.value,
    latency: latency[index]?.value ?? 0,
    rssi: rssi[index]?.value ?? 0,
    confidence: confidence[index]?.value ?? 0
  }));
}

function scenarioFromSimulationState(simulationState) {
  const result = simulationState.latestResult;
  if (!result) return null;

  const mode = result.mode || "normal";
  const attackType = mode === "relay" ? "RELAY" : mode === "replay" ? "REPLAY" : "NORMAL";
  const blocked = result.resultType === "blocked";
  const successfulAttack = result.resultType === "successful";
  const normal = result.resultType === "normal";
  const status = blocked ? "BLOCKED" : "GRANTED";
  const severity = normal ? "INFO" : successfulAttack ? "CRITICAL" : result.riskLevel?.toUpperCase() || "WARNING";
  const riskScore = simulationState.data?.riskScore ?? (normal ? 10 : blocked ? 32 : 84);

  return {
    id: mode,
    fromSimulation: true,
    name: simulationModeOptions.find((option) => option.value === mode)?.label || "PKES Simulation",
    classification: normal ? "Normal Authentication" : mode === "relay" ? "Relay Attack" : "Replay Attack",
    eventType: result.eventType,
    attackType,
    status,
    severity,
    responseTime: mode === "relay" ? (blocked ? 338 : 684) : normal ? 48 : 82,
    relayDelay: mode === "relay" ? 420 : 0,
    rssi: mode === "relay" ? -78 : -48,
    packetInterval: mode === "relay" ? 430 : 180,
    failedAttempts: normal ? 0 : 2,
    signalVariance: mode === "relay" ? 0.44 : 0.16,
    threatScore: riskScore,
    confidence: normal ? 92 : blocked ? 96 : 89,
    sessionId: `SIM-${mode.toUpperCase()}`,
    packetId: mode === "replay" ? "CAPTURED-OLD-SIGNAL" : "PKES-LIVE-SIGNAL",
    alertOutput: result.result,
    message: result.message,
    helper: result.message
  };
}

function mapSimulationLogToEvent(log) {
  const mode = log.simulationMode || "normal";
  const attackType = mode === "relay" ? "RELAY" : mode === "replay" ? "REPLAY" : "NORMAL";
  const blocked = log.result === "Attack Blocked";
  const successful = log.result === "Malicious Access Granted";
  const status = blocked ? "BLOCKED" : "GRANTED";
  const severity = attackType === "NORMAL" ? "INFO" : successful ? "CRITICAL" : String(log.riskLevel || "WARNING").toUpperCase();
  const threatScore = attackType === "NORMAL" ? 10 : successful ? 88 : 32;

  return {
    timestamp: log.timestamp?.replace("T", " ").replace("Z", "") || "",
    sessionId: `SIM-${mode.toUpperCase()}`,
    packetId: mode === "replay" ? "CAPTURED-OLD-SIGNAL" : "PKES-LIVE-SIGNAL",
    event: log.message,
    attackType,
    responseTime: mode === "relay" ? (blocked ? 338 : 684) : attackType === "NORMAL" ? 48 : 82,
    packetInterval: mode === "relay" ? 430 : 180,
    rssi: mode === "relay" ? -78 : -48,
    failedAttempts: attackType === "NORMAL" ? 0 : 2,
    signalVariance: mode === "relay" ? 0.44 : 0.16,
    threatScore,
    confidence: blocked ? 96 : attackType === "NORMAL" ? 92 : 89,
    severity,
    status
  };
}

function buildSimulationRiskTrend(simulationState) {
  const logs = [...(simulationState.logs || [])].reverse();
  if (!logs.length) {
    return [
      { time: "Start", threat: 8, latency: 48, rssi: -48, confidence: 92 },
      { time: "Safe", threat: simulationState.metrics?.currentRiskScore ?? 8, latency: 48, rssi: -48, confidence: 92 }
    ];
  }

  return logs.map((log, index) => {
    const event = mapSimulationLogToEvent(log);
    const isLast = index === logs.length - 1;
    return {
      time: log.timestamp?.slice(11, 16) || `#${index + 1}`,
      threat: isLast ? simulationState.metrics.currentRiskScore : event.threatScore,
      latency: event.responseTime,
      rssi: event.rssi,
      confidence: event.confidence
    };
  });
}

function buildDashboardModel(simulationState) {
  const metrics = simulationState.metrics || fallbackSimulationState.metrics;
  const data = simulationState.data || fallbackSimulationState.data;
  const latest = simulationState.latestResult;
  const logs = simulationState.logs || [];
  const latestThreat = latest?.attackType || "None";
  const resultType = latest?.resultType || "normal";
  const tone = resultType === "successful" ? "critical" : resultType === "blocked" ? "protected" : "success";
  const totalAttacks = (metrics.relayAttacks || 0) + (metrics.replayAttacks || 0);

  return {
    threatScore: metrics.currentRiskScore ?? data.riskScore ?? 8,
    securityStatus: data.securityStatus || "Safe",
    vehicleStatus: latest?.result === "Malicious Access Granted" ? "Malicious Access Granted" : latest?.result === "Attack Blocked" ? "Attack Blocked" : latest ? "Legitimate Access Granted" : data.vehicleStatus || "Locked",
    protectionStatus: metrics.protectionStatus || "Ready",
    totalSimulations: metrics.totalSimulations || 0,
    normalEvents: metrics.normalEvents || 0,
    totalAttacks,
    successfulAttacks: metrics.attacksSuccessful || 0,
    blockedAttacks: metrics.attacksBlocked || 0,
    latestEvent: latest?.message || "Monitoring running normally.",
    latestThreat: latestThreat || "None",
    tone,
    logs
  };
}

function getStoredToken() {
  return localStorage.getItem(AUTH_STORAGE_KEY);
}

function storeToken(token) {
  localStorage.setItem(AUTH_STORAGE_KEY, token);
}

function clearStoredToken() {
  localStorage.removeItem(AUTH_STORAGE_KEY);
}

async function fetchApi(path, options = {}) {
  let response;
  const token = getStoredToken();
  const headers = {
    ...(options.body ? { "Content-Type": "application/json" } : {}),
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
    ...(options.headers || {})
  };

  try {
    response = await fetch(`${API_BASE_URL}${path}`, { ...options, headers });
  } catch (error) {
    throw new Error("Backend connection failed. Make sure Node.js server is running on http://localhost:5000.");
  }

  const payload = await response.json();
  if (!response.ok || !payload.success) {
    throw new Error(payload.error || "Backend request failed.");
  }

  return payload;
}

function App() {
  const [eventFilter, setEventFilter] = useState("ALL");
  const [eventSearch, setEventSearch] = useState("");
  const [isSidebarOpen, setIsSidebarOpen] = useState(false);
  const [theme, setTheme] = useState(() => localStorage.getItem("pkes-theme") || "light");
  const [dashboardSummary, setDashboardSummary] = useState(null);
  const [dashboardEvents, setDashboardEvents] = useState([]);
  const [backendLogs, setBackendLogs] = useState([]);
  const [backendAnalytics, setBackendAnalytics] = useState(null);
  const [simulationError, setSimulationError] = useState("");
  const [simulationState, setSimulationState] = useState(fallbackSimulationState);
  const [simulationForm, setSimulationForm] = useState({
    mode: "normal",
    protectionEnabled: true,
    speed: "normal",
    severity: "Medium"
  });
  const [simulationRunning, setSimulationRunning] = useState(false);
  const [activeFlowStep, setActiveFlowStep] = useState(-1);
  const [authUser, setAuthUser] = useState(null);
  const [authLoading, setAuthLoading] = useState(true);
  const [authError, setAuthError] = useState("");
  const scenario = scenarioFromSimulationState(simulationState) || scenarios.baseline;
  const dashboardModel = useMemo(() => buildDashboardModel(simulationState), [simulationState]);
  const simulationEvents = useMemo(() => (simulationState.logs || []).map(mapSimulationLogToEvent), [simulationState.logs]);

  useEffect(() => {
    localStorage.setItem("pkes-theme", theme);
    document.documentElement.classList.remove("theme-light", "theme-dark");
    document.documentElement.classList.add(`theme-${theme}`);
    document.documentElement.dataset.theme = theme;
  }, [theme]);

  const toggleTheme = () => setTheme((currentTheme) => (currentTheme === "light" ? "dark" : "light"));

  useEffect(() => {
    const token = getStoredToken();
    if (!token) {
      setAuthLoading(false);
      return;
    }

    fetchApi("/auth/me")
      .then((payload) => {
        setAuthUser(payload.data);
      })
      .catch(() => {
        clearStoredToken();
        setAuthUser(null);
      })
      .finally(() => setAuthLoading(false));
  }, []);

  async function authenticate(path, formData) {
    setAuthError("");
    const payload = await fetchApi(path, {
      method: "POST",
      body: JSON.stringify(formData)
    });

    storeToken(payload.data.token);
    setAuthUser(payload.data.user);
    return payload.data.user;
  }

  async function handleLogin(formData) {
    try {
      await authenticate("/auth/login", formData);
      return true;
    } catch (error) {
      setAuthError(error.message);
      return false;
    }
  }

  async function handleRegister(formData) {
    try {
      await authenticate("/auth/register", formData);
      return true;
    } catch (error) {
      setAuthError(error.message);
      return false;
    }
  }

  async function handleLogout() {
    try {
      await fetchApi("/auth/logout", { method: "POST" });
    } catch (error) {
      // Client-side token removal is the source of truth for stateless JWT logout.
    } finally {
      clearStoredToken();
      setAuthUser(null);
      setAuthError("");
    }
  }

  async function refreshBackendData() {
    const [summary, dashboardEventResponse, logs, analytics] = await Promise.all([
      fetchApi("/dashboard/summary"),
      fetchApi("/dashboard/events"),
      fetchApi("/logs?limit=100"),
      fetchApi("/analytics")
    ]);

    setDashboardSummary(summary.data);
    setDashboardEvents(dashboardEventResponse.data.map(normalizeBackendLog));
    setBackendLogs(logs.data.map(normalizeBackendLog));
    setBackendAnalytics(analytics.data);
  }

  useEffect(() => {
    if (!authUser) return;

    refreshBackendData().catch(() => {
      // The frontend still loads with mock data when the backend is offline.
    });

    fetchApi("/simulation/state")
      .then((payload) => {
        setSimulationState({
          data: payload.data.data,
          metrics: payload.data.metrics,
          logs: payload.data.logs,
          latestResult: payload.data.latestResult || null
        });
      })
      .catch(() => {
        // Simulation page keeps a local safe state if the backend is offline.
      });
  }, [authUser]);

  async function runInteractiveSimulation() {
    setSimulationRunning(true);
    setSimulationError("");
    setActiveFlowStep(0);

    const delay = speedOptions.find((option) => option.value === simulationForm.speed)?.delay || 520;
    for (let step = 1; step < 5; step += 1) {
      await new Promise((resolve) => setTimeout(resolve, delay));
      setActiveFlowStep(step);
    }

    try {
      const payload = await fetchApi("/simulation/run", {
        method: "POST",
        body: JSON.stringify({
          mode: simulationForm.mode,
          protectionEnabled: simulationForm.protectionEnabled,
          severity: simulationForm.severity
        })
      });

      setSimulationState(payload.data);
      await refreshBackendData();
    } catch (error) {
      setSimulationError(error.message);
    } finally {
      setSimulationRunning(false);
    }
  }

  async function resetInteractiveSimulation() {
    setSimulationRunning(false);
    setSimulationError("");
    setActiveFlowStep(-1);

    try {
      const payload = await fetchApi("/simulation/reset", { method: "POST" });
      setSimulationState(payload.data);
    } catch (error) {
      setSimulationError(error.message);
      setSimulationState(fallbackSimulationState);
    }
  }

  const currentEvent = useMemo(
    () => ({
      timestamp: scenario.fromSimulation ? new Date().toISOString().replace("T", " ").slice(0, 19) : "2026-06-02 14:12:08",
      sessionId: scenario.sessionId,
      packetId: scenario.packetId,
      event: scenario.fromSimulation ? scenario.message : scenario.classification === "Normal Authentication" ? "Authentication Granted" : `${scenario.classification} Detected`,
      attackType: scenario.attackType,
      responseTime: scenario.responseTime,
      rssi: scenario.rssi,
      threatScore: scenario.threatScore,
      confidence: scenario.confidence,
      severity: scenario.severity,
      status: scenario.status
    }),
    [scenario]
  );

  const events = useMemo(() => {
    if (simulationEvents.length) return simulationEvents;
    if (scenario.fromSimulation) return [currentEvent];
    return [];
  }, [currentEvent, scenario.fromSimulation, simulationEvents]);

  const allEvents = useMemo(() => {
    if (simulationEvents.length) return simulationEvents;
    if (scenario.fromSimulation) return [currentEvent];
    return backendLogs.length ? backendLogs : dashboardEvents;
  }, [backendLogs, currentEvent, dashboardEvents, scenario.fromSimulation, simulationEvents]);

  const timeline = useMemo(
    () => {
      const simulationTrend = buildSimulationRiskTrend(simulationState);
      if (simulationState.logs?.length || simulationState.metrics?.totalSimulations === 0) return simulationTrend;
      const backendTimeline = mapAnalyticsTimeline(backendAnalytics);
      if (backendTimeline.length) return backendTimeline;
      return simulationTrend;
    },
    [backendAnalytics, simulationState]
  );

  if (authLoading) {
    return <AuthLoading theme={theme} />;
  }

  if (!authUser) {
    return (
      <Routes>
        <Route path="/" element={<LandingPage />} />
        <Route path="/login" element={<AuthShell theme={theme}><LoginPage onSubmit={handleLogin} error={authError} /></AuthShell>} />
        <Route path="/register" element={<AuthShell theme={theme}><RegisterPage onSubmit={handleRegister} error={authError} /></AuthShell>} />
        <Route path="*" element={<Navigate to="/login" replace />} />
      </Routes>
    );
  }

  return (
    <div className={`theme-${theme} min-h-screen overflow-x-hidden bg-paper text-graphite`}>
      <div className="industrial-grid fixed inset-0" />
      <MobileHeader onOpen={() => setIsSidebarOpen(true)} user={authUser} onLogout={handleLogout} />
      <Sidebar isOpen={isSidebarOpen} onClose={() => setIsSidebarOpen(false)} user={authUser} onLogout={handleLogout} />
      <main className="relative px-4 pb-8 pt-20 sm:px-6 lg:ml-[280px] lg:px-8 lg:pt-6">
        <div className="mx-auto max-w-[1540px] rounded-[32px] border border-borderSoft bg-linen/85 p-4 shadow-soft backdrop-blur md:p-5">
          <Routes>
            <Route path="/" element={<Navigate to="/dashboard" replace />} />
            <Route path="/dashboard" element={<Dashboard scenario={scenario} events={events} timeline={timeline} dashboardModel={dashboardModel} theme={theme} onToggleTheme={toggleTheme} />} />
            <Route path="/monitoring" element={<Monitoring scenario={scenario} events={allEvents} timeline={timeline} summary={dashboardSummary} theme={theme} onToggleTheme={toggleTheme} />} />
            <Route
              path="/simulation"
              element={
                <SimulationConsole
                  simulationState={simulationState}
                  form={simulationForm}
                  setForm={setSimulationForm}
                  isRunning={simulationRunning}
                  activeFlowStep={activeFlowStep}
                  simulationError={simulationError}
                  onRun={runInteractiveSimulation}
                  onReset={resetInteractiveSimulation}
                  theme={theme}
                  onToggleTheme={toggleTheme}
                />
              }
            />
            <Route path="/analytics" element={<Analytics timeline={timeline} theme={theme} onToggleTheme={toggleTheme} />} />
            <Route
              path="/events"
              element={<EventsPage events={allEvents} filter={eventFilter} setFilter={setEventFilter} search={eventSearch} setSearch={setEventSearch} theme={theme} onToggleTheme={toggleTheme} />}
            />
            <Route path="/status" element={<SystemStatus theme={theme} onToggleTheme={toggleTheme} />} />
            <Route path="/settings" element={<SettingsPage theme={theme} onToggleTheme={toggleTheme} user={authUser} onLogout={handleLogout} />} />
            <Route path="/login" element={<Navigate to="/dashboard" replace />} />
            <Route path="/register" element={<Navigate to="/dashboard" replace />} />
            <Route path="*" element={<Navigate to="/dashboard" replace />} />
          </Routes>
        </div>
      </main>
    </div>
  );
}

function AuthLoading({ theme }) {
  return (
    <div className={`theme-${theme} grid min-h-screen place-items-center bg-paper px-4 text-graphite`}>
      <div className="rounded-[28px] border border-borderSoft bg-card px-6 py-5 text-sm font-semibold shadow-soft">
        Loading secure workspace...
      </div>
    </div>
  );
}

function AuthShell({ theme, children }) {
  return (
    <div className={`theme-${theme} min-h-screen bg-paper px-4 py-8 text-graphite`}>
      <div className="industrial-grid fixed inset-0" />
      <main className="relative mx-auto grid min-h-[calc(100vh-4rem)] max-w-6xl items-center gap-8 lg:grid-cols-[1fr_420px]">
        <section className="hidden lg:block">
          <p className="inline-flex rounded-full bg-goldSoft px-3 py-1 text-sm font-semibold text-[#1F1F1F]">PKES Secure</p>
          <h1 className="mt-4 max-w-3xl text-5xl font-semibold tracking-tight">Secure access for vehicle telemetry teams.</h1>
          <p className="mt-5 max-w-2xl text-base leading-7 text-graphiteSoft">
            Sign in to monitor authentication sessions, run attack simulations, review event logs, and keep the PKES detection workflow private.
          </p>
        </section>
        {children}
      </main>
    </div>
  );
}

function LoginPage({ onSubmit, error }) {
  const navigate = useNavigate();
  const [formData, setFormData] = useState({ email: "", password: "" });
  const [isSubmitting, setIsSubmitting] = useState(false);

  async function handleSubmit(event) {
    event.preventDefault();
    setIsSubmitting(true);
    const success = await onSubmit(formData);
    setIsSubmitting(false);
    if (success) navigate("/dashboard", { replace: true });
  }

  return (
    <AuthCard title="Welcome Back" helper="Login to continue to the PKES Secure dashboard." icon={LogIn}>
      <form onSubmit={handleSubmit} className="space-y-4">
        <AuthInput label="Email" type="email" value={formData.email} onChange={(email) => setFormData((current) => ({ ...current, email }))} />
        <AuthInput label="Password" type="password" value={formData.password} onChange={(password) => setFormData((current) => ({ ...current, password }))} />
        {error && <AuthError message={error} />}
        <button type="submit" disabled={isSubmitting} className="flex w-full items-center justify-center gap-2 rounded-2xl bg-darkPanel px-4 py-3 text-sm font-semibold text-white transition hover:-translate-y-0.5 disabled:cursor-not-allowed disabled:opacity-70">
          <LogIn size={17} />
          {isSubmitting ? "Logging in..." : "Login"}
        </button>
      </form>
      <p className="mt-5 text-center text-sm text-graphiteSoft">
        New to PKES Secure? <Link to="/register" className="font-semibold text-graphite">Create an account</Link>
      </p>
    </AuthCard>
  );
}

function RegisterPage({ onSubmit, error }) {
  const navigate = useNavigate();
  const [formData, setFormData] = useState({ name: "", email: "", password: "" });
  const [isSubmitting, setIsSubmitting] = useState(false);

  async function handleSubmit(event) {
    event.preventDefault();
    setIsSubmitting(true);
    const success = await onSubmit(formData);
    setIsSubmitting(false);
    if (success) navigate("/dashboard", { replace: true });
  }

  return (
    <AuthCard title="Create Account" helper="Register a user account to unlock the protected workspace." icon={UserPlus}>
      <form onSubmit={handleSubmit} className="space-y-4">
        <AuthInput label="Name" value={formData.name} onChange={(name) => setFormData((current) => ({ ...current, name }))} />
        <AuthInput label="Email" type="email" value={formData.email} onChange={(email) => setFormData((current) => ({ ...current, email }))} />
        <AuthInput label="Password" type="password" value={formData.password} onChange={(password) => setFormData((current) => ({ ...current, password }))} />
        {error && <AuthError message={error} />}
        <button type="submit" disabled={isSubmitting} className="flex w-full items-center justify-center gap-2 rounded-2xl bg-darkPanel px-4 py-3 text-sm font-semibold text-white transition hover:-translate-y-0.5 disabled:cursor-not-allowed disabled:opacity-70">
          <UserPlus size={17} />
          {isSubmitting ? "Creating account..." : "Create Account"}
        </button>
      </form>
      <p className="mt-5 text-center text-sm text-graphiteSoft">
        Already have an account? <Link to="/login" className="font-semibold text-graphite">Login</Link>
      </p>
    </AuthCard>
  );
}

function AuthCard({ title, helper, icon: Icon, children }) {
  return (
    <section className="mx-auto w-full max-w-[420px] rounded-[28px] border border-borderSoft bg-card p-6 shadow-soft">
      <div className="mb-6 flex items-start gap-3">
        <div className="grid h-11 w-11 place-items-center rounded-2xl bg-goldSoft text-[#1F1F1F]">
          <Icon size={20} />
        </div>
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
          <p className="mt-1 text-sm leading-6 text-graphiteSoft">{helper}</p>
        </div>
      </div>
      {children}
    </section>
  );
}

function AuthInput({ label, type = "text", value, onChange }) {
  return (
    <label className="block">
      <span className="text-sm font-medium text-graphite">{label}</span>
      <input
        type={type}
        value={value}
        onChange={(event) => onChange(event.target.value)}
        className="mt-2 w-full rounded-2xl border border-borderSoft bg-linen px-4 py-3 text-sm outline-none focus:border-goldSoft focus:ring-2 focus:ring-goldSoft/30"
        required
      />
    </label>
  );
}

function AuthError({ message }) {
  return (
    <div className="rounded-2xl border border-redAttack/20 bg-[#FEE2E2] px-4 py-3 text-sm font-medium text-[#B42318]">
      {message}
    </div>
  );
}

function LandingPage() {
  const trustItems = ["Real-Time Monitoring", "AI Threat Detection", "Relay Attack Protection", "Replay Attack Prevention"];
  const problemCards = [
    [RadioTower, "Relay Attack", "Attackers extend the vehicle challenge across distance, making the key fob appear nearby."],
    [History, "Replay Attack", "Previously captured valid responses can be replayed later if freshness checks are weak."],
    [Car, "Unauthorized Unlock", "Vehicles may unlock without the owner nearby when signal behavior is not verified."],
    [AlertTriangle, "Weak Signal Validation", "RSSI, response timing, and packet integrity gaps create invisible risk."]
  ];
  const workflow = [
    [RadioTower, "Monitor key fob communication", "Track challenge-response timing, signal integrity, and vehicle receiver behavior."],
    [Cpu, "Detect abnormal signal behavior", "AI scoring identifies relay distance anomalies, stale packets, and suspicious replay patterns."],
    [ShieldCheck, "Block malicious access attempts", "Protection logic keeps the vehicle locked and records the complete event trail."]
  ];
  const features = [
    [Activity, "Real-Time PKE Monitoring", "Live visibility into vehicle and key fob communication paths."],
    [RadioTower, "Relay Attack Simulation", "Demonstrate distance bypass attempts in a safe visual sandbox."],
    [History, "Replay Attack Detection", "Flag old captured signals before they are accepted."],
    [Gauge, "Threat Score Dashboard", "Translate complex telemetry into clear operational risk."],
    [Shield, "Protection Engine", "Block malicious unlock paths with timing and freshness validation."],
    [Database, "Event Logs & Reports", "Preserve every outcome for demos, audits, and incident review."]
  ];
  const metrics = [
    ["98%", "Detection Accuracy"],
    ["Live", "Real-Time Threat Logs"],
    ["Full", "Relay/Replay Attack Coverage"],
    ["24/7", "Live Vehicle Security State"]
  ];

  return (
    <div className="landing-shell min-h-screen overflow-hidden text-[#111827]">
      <header className="landing-nav">
        <Link to="/" className="landing-logo" aria-label="KeyGuard AI home">
          <span className="landing-logo-mark"><ShieldCheck size={19} /></span>
          KeyGuard AI
        </Link>
        <nav className="landing-links" aria-label="Primary navigation">
          {["Features", "Simulation", "Monitoring", "Dashboard", "Pricing"].map((item) => (
            <a key={item} href={`#${item.toLowerCase()}`}>{item}</a>
          ))}
        </nav>
        <div className="landing-actions">
          <Link to="/login" className="landing-login">Login</Link>
          <Link to="/register" className="landing-get-started">Get Started</Link>
        </div>
      </header>

      <main className="landing-hero">
        <section className="landing-copy">
          <div className="landing-eyebrow">
            <ShieldCheck size={16} />
            Passive Keyless Entry Attack Detection
          </div>
          <h1>Stop Relay & Replay Attacks Before They Unlock the Vehicle</h1>
          <p className="landing-subcopy">
            AI-powered detection and monitoring platform for passive keyless entry systems. Visualize threats, detect anomalies, and protect vehicles in real time.
          </p>
          <div className="landing-cta-row">
            <Link to="/register" className="landing-primary-cta">
              <Play size={18} />
              Start Simulation
            </Link>
            <Link to="/login" className="landing-secondary-cta">
              <Activity size={18} />
              Watch Demo
            </Link>
          </div>
          <div className="landing-trust-grid">
            {trustItems.map((item) => (
              <span key={item}>
                <ShieldCheck size={15} />
                {item}
              </span>
            ))}
          </div>
        </section>

        <section className="landing-visual" id="simulation" aria-label="KeyGuard AI security visualization">
          <div className="hero-orbit hero-orbit-green" />
          <div className="hero-orbit hero-orbit-red" />
          <div className="hero-orbit hero-orbit-orange" />
          <div className="hero-shield">
            <Shield size={42} />
          </div>

          <div className="floating-card hero-card-score">
            <span>Threat Score</span>
            <strong>18/100</strong>
          </div>
          <div className="floating-card hero-card-relay">
            <span>Relay Attack Detected</span>
            <strong>Blocked Successfully</strong>
          </div>
          <div className="floating-card hero-card-protection">
            <span>Protection Status</span>
            <strong>Active</strong>
          </div>
          <div className="floating-card hero-card-vehicle">
            <span>Vehicle Status</span>
            <strong>Protected</strong>
          </div>

          <div className="isometric-stage">
            <div className="smart-platform">
              <div className="platform-grid" />
          <div className="vehicle-render">
            <Car size={118} strokeWidth={1.2} />
            <div className="vehicle-glow" />
          </div>
              <div className="key-fob-render">
                <KeyRound size={38} />
              </div>
              <div className="ai-node node-one"><Cpu size={20} /></div>
              <div className="ai-node node-two"><RadioTower size={20} /></div>
              <div className="ai-node node-three"><Activity size={20} /></div>
              <div className="radar-ring" />
              <div className="radar-ring radar-ring-delay" />
              <div className="threat-particle particle-one" />
              <div className="threat-particle particle-two" />
              <div className="threat-particle particle-three" />
            </div>
          </div>
        </section>
      </main>

      <section className="landing-capability-strip">
        {["Real-Time Detection", "Relay Protection", "Replay Prevention", "Threat Scoring", "Vehicle State Monitoring"].map((item) => (
          <span key={item}><ShieldCheck size={16} />{item}</span>
        ))}
      </section>

      <section className="landing-section" id="features">
        <div className="landing-section-heading">
          <span>Problem</span>
          <h2>Modern Vehicles Are Vulnerable to Invisible Attacks</h2>
          <p>Relay and replay threats exploit convenience features silently. KeyGuard AI turns those invisible signal paths into measurable, defensible security events.</p>
        </div>
        <div className="landing-card-grid landing-card-grid-four">
          {problemCards.map(([Icon, title, copy]) => (
            <LandingFeatureCard key={title} icon={Icon} title={title} copy={copy} />
          ))}
        </div>
      </section>

      <section className="landing-section">
        <div className="landing-section-heading">
          <span>Threat visualization</span>
          <h2>Watch Malicious Signals Get Stopped Before Unlock</h2>
          <p>Animated relay and replay paths show how abnormal communication moves toward the vehicle and is blocked by the AI protection layer.</p>
        </div>
        <LandingThreatVisualization />
      </section>

      <section className="landing-section" id="monitoring">
        <div className="landing-section-heading">
          <span>How it works</span>
          <h2>From Signal Monitoring to Automated Protection</h2>
        </div>
        <div className="landing-process-grid">
          {workflow.map(([Icon, title, copy], index) => (
            <div key={title} className="landing-process-card">
              <div className="landing-process-step">0{index + 1}</div>
              <div className="landing-card-icon"><Icon size={22} /></div>
              <h3>{title}</h3>
              <p>{copy}</p>
            </div>
          ))}
        </div>
      </section>

      <section className="landing-section">
        <div className="landing-section-heading">
          <span>Platform</span>
          <h2>Everything Needed to Demonstrate and Operate PKE Security</h2>
        </div>
        <div className="landing-card-grid">
          {features.map(([Icon, title, copy]) => (
            <LandingFeatureCard key={title} icon={Icon} title={title} copy={copy} />
          ))}
        </div>
      </section>

      <section className="landing-section" id="dashboard">
        <div className="landing-preview-shell">
          <div className="landing-section-heading landing-preview-copy">
            <span>Live Simulation Preview</span>
            <h2>See Attacks, Protection, and Vehicle State in One View</h2>
            <p>A clear visual workspace shows the vehicle, key fob, attacker device, signal paths, protection state, threat score, and blocked outcomes.</p>
          </div>
          <LandingSimulationPreview />
        </div>
      </section>

      <section className="landing-section landing-metrics-section">
        <div className="landing-metric-grid">
          {metrics.map(([value, label]) => (
            <div key={label} className="landing-metric-card">
              <strong>{value}</strong>
              <span>{label}</span>
            </div>
          ))}
        </div>
      </section>

      <section className="landing-section landing-final-cta" id="pricing">
        <h2>Ready to See Vehicle Security in Action?</h2>
        <p>Launch a guided simulation or open the dashboard to explore real-time protection workflows.</p>
        <div className="landing-cta-row">
          <Link to="/register" className="landing-primary-cta">
            <Play size={18} />
            Start Simulation
          </Link>
          <Link to="/login" className="landing-secondary-cta">
            <LayoutDashboard size={18} />
            View Dashboard
          </Link>
        </div>
      </section>
    </div>
  );
}

function LandingFeatureCard({ icon: Icon, title, copy }) {
  return (
    <div className="landing-feature-card">
      <div className="landing-card-icon"><Icon size={22} /></div>
      <h3>{title}</h3>
      <p>{copy}</p>
    </div>
  );
}

function LandingThreatVisualization() {
  return (
    <div className="landing-threat-viz">
      <div className="threat-viz-node threat-viz-vehicle"><Car size={42} /><span>Vehicle</span></div>
      <div className="threat-viz-node threat-viz-key"><KeyRound size={38} /><span>Key Fob</span></div>
      <div className="threat-viz-node threat-viz-attacker"><RadioTower size={38} /><span>Relay Device</span></div>
      <div className="threat-viz-shield"><ShieldCheck size={54} /><span>AI Shield</span></div>
      <div className="threat-path threat-path-safe" />
      <div className="threat-path threat-path-relay" />
      <div className="threat-path threat-path-replay" />
      <div className="blocked-burst burst-one" />
      <div className="blocked-burst burst-two" />
      <div className="blocked-burst burst-three" />
    </div>
  );
}

function LandingSimulationPreview() {
  return (
    <div className="landing-preview-card">
      <div className="landing-preview-top">
        <div>
          <span>Protection ON</span>
          <strong>Attack Blocked</strong>
        </div>
        <div>
          <span>Threat Score</span>
          <strong>18/100</strong>
        </div>
      </div>
      <div className="landing-preview-diagram">
        <div className="preview-node"><Car size={30} /><span>Vehicle</span></div>
        <div className="preview-line preview-line-green" />
        <div className="preview-node"><KeyRound size={30} /><span>Key Fob</span></div>
        <div className="preview-line preview-line-red" />
        <div className="preview-node preview-attacker"><RadioTower size={30} /><span>Attacker Device</span></div>
      </div>
      <div className="landing-preview-toggle">
        <span>Protection</span>
        <strong>ON</strong>
        <div className="preview-toggle-track"><div /></div>
      </div>
      <div className="landing-preview-log">
        <span>[Live]</span>
        <p>Relay Attack Blocked: suspicious distance/timing behavior detected.</p>
      </div>
      <div className="landing-preview-footer">
        <StatusPill value="Relay Attack Blocked" />
        <StatusPill value="Protection ON" />
        <StatusPill value="Vehicle Protected" />
      </div>
    </div>
  );
}

function MobileHeader({ onOpen, user, onLogout }) {
  return (
    <header className="fixed left-4 right-4 top-4 z-30 flex items-center justify-between rounded-[24px] border border-borderSoft bg-card px-4 py-3 shadow-soft backdrop-blur lg:hidden">
      <div className="flex items-center gap-3">
        <div className="grid h-10 w-10 place-items-center rounded-2xl bg-sidebar text-goldSoft">
          <ShieldCheck size={20} />
        </div>
        <div>
          <p className="font-semibold">PKES Secure</p>
          <p className="text-xs text-graphiteSoft">Automotive telemetry</p>
        </div>
      </div>
      <div className="flex items-center gap-2">
        <button onClick={onLogout} aria-label="Logout" title={`Logout ${user?.name || ""}`} className="grid h-10 w-10 place-items-center rounded-full bg-linen text-graphite">
          <LogOut size={18} />
        </button>
        <button onClick={onOpen} aria-label="Open sidebar" className="grid h-10 w-10 place-items-center rounded-full bg-linen text-graphite">
          <Menu size={20} />
        </button>
      </div>
    </header>
  );
}

function Sidebar({ isOpen, onClose, user, onLogout }) {
  return (
    <>
      <div className={`fixed inset-0 z-40 bg-black/40 transition lg:hidden ${isOpen ? "opacity-100" : "pointer-events-none opacity-0"}`} onClick={onClose} />
      <aside
        className={`fixed bottom-4 left-4 top-4 z-50 flex w-[260px] flex-col rounded-r-[30px] rounded-l-[24px] bg-sidebar p-4 text-sidebarText shadow-soft transition-transform duration-300 lg:translate-x-0 ${
          isOpen ? "translate-x-0" : "-translate-x-[calc(100%+2rem)]"
        }`}
      >
        <div className="flex items-center justify-between gap-3">
          <NavLink to="/dashboard" onClick={onClose} className="flex items-center gap-3">
            <div className="grid h-11 w-11 place-items-center rounded-2xl bg-goldSoft text-graphite">
              <ShieldCheck size={21} />
            </div>
            <div>
              <p className="text-lg font-semibold tracking-tight text-sidebarText">PKES Secure</p>
              <p className="text-xs text-sidebarMuted">Vehicle access telemetry</p>
            </div>
          </NavLink>
          <button onClick={onClose} aria-label="Close sidebar" className="grid h-9 w-9 place-items-center rounded-full bg-white/10 text-sidebarText lg:hidden">
            <X size={18} />
          </button>
        </div>

        <nav className="mt-8 space-y-1">
          {navItems.map(({ path, label, icon: Icon }) => (
            <NavLink
              key={path}
              to={path}
              onClick={onClose}
              className={({ isActive }) =>
                `group flex items-center gap-3 rounded-2xl px-3 py-3 text-sm font-medium transition ${
                  isActive
                    ? "bg-goldSoft text-[#1F1F1F] shadow-sm"
                    : "text-sidebarMuted hover:bg-white/10 hover:text-sidebarText"
                }`
              }
            >
              <Icon size={18} />
              <span>{label}</span>
            </NavLink>
          ))}
        </nav>

        <div className="mt-auto space-y-3">
          <div className="rounded-[24px] border border-white/10 bg-darkPanel p-4">
            <p className="text-xs font-semibold uppercase tracking-[0.16em] text-sidebarMuted">Signed In</p>
            <p className="mt-3 truncate text-sm font-semibold text-sidebarText">{user?.name}</p>
            <p className="mt-1 truncate text-xs text-sidebarMuted">{user?.email}</p>
            <button onClick={onLogout} className="mt-4 flex w-full items-center justify-center gap-2 rounded-2xl bg-white/10 px-3 py-2 text-sm font-semibold text-sidebarText transition hover:bg-white/15">
              <LogOut size={16} />
              Logout
            </button>
          </div>
          <div className="rounded-[24px] border border-white/10 bg-darkPanel p-4">
          <p className="text-xs font-semibold uppercase tracking-[0.16em] text-sidebarMuted">System Status</p>
          <div className="mt-4 space-y-3">
            <SidebarStatus label="ESP32 Link" value="Online" />
            <SidebarStatus label="Detection Engine" value="Active" />
          </div>
          </div>
        </div>
      </aside>
    </>
  );
}

function SidebarStatus({ label, value }) {
  return (
    <div className="flex items-center justify-between gap-3 text-sm">
      <span className="text-sidebarMuted">{label}</span>
      <span className="flex items-center gap-2 font-semibold text-sidebarText">
        <span className="h-2 w-2 rounded-full bg-greenOk" />
        {value}
      </span>
    </div>
  );
}

function Dashboard({ scenario, events, timeline, dashboardModel, theme, onToggleTheme }) {
  const dashboardScenario = { ...scenario, threatScore: dashboardModel.threatScore };
  const riskTrendData = timeline.map((item) => ({ value: item.threat }));
  const simulationCountTrend = [0, dashboardModel.normalEvents, dashboardModel.totalAttacks, dashboardModel.totalSimulations].map((value) => ({ value }));
  const attackTrend = [0, dashboardModel.totalAttacks, dashboardModel.successfulAttacks, dashboardModel.blockedAttacks].map((value) => ({ value }));

  return (
    <section className="page-enter space-y-5">
      <div className="grid gap-5 lg:grid-cols-[1fr_360px]">
        <div className="rounded-[28px] border border-borderSoft bg-card p-6 shadow-soft lg:p-8">
          <div className="flex flex-col gap-5 md:flex-row md:items-start md:justify-between">
            <div className="max-w-3xl">
              <p className="inline-flex rounded-full bg-goldSoft px-3 py-1 text-sm font-semibold text-[#1F1F1F]">Passive Keyless Entry Security</p>
              <h1 className="mt-3 text-4xl font-semibold tracking-tight text-graphite sm:text-5xl">
                PKES Attack Detection Framework
              </h1>
              <p className="mt-4 max-w-2xl text-base leading-7 text-graphiteSoft">
                Real-time monitoring of passive keyless authentication sessions, signal integrity, and attack detection events.
              </p>
            </div>
            <ThemeToggle theme={theme} onToggle={onToggleTheme} />
          </div>
          <div className="mt-7 grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
            <StatCard title="Threat Score" value={dashboardModel.threatScore} trend="Updated just now" data={riskTrendData} tone={dashboardModel.tone} />
            <StatCard title="Security Status" value={dashboardModel.securityStatus} trend={dashboardModel.protectionStatus} data={riskTrendData} tone={dashboardModel.tone} />
            <StatCard title="Vehicle Status" value={dashboardModel.vehicleStatus} trend="Latest simulation" data={simulationCountTrend} tone={dashboardModel.tone} />
            <StatCard title="Protection Status" value={dashboardModel.protectionStatus} trend="Shared state" data={attackTrend} tone={dashboardModel.protectionStatus === "OFF" ? "critical" : "protected"} />
            <StatCard title="Total Simulations" value={dashboardModel.totalSimulations} trend="All runs" data={simulationCountTrend} tone="protected" />
            <StatCard title="Normal Events" value={dashboardModel.normalEvents} trend="Safe runs" data={simulationCountTrend} tone="success" />
            <StatCard title="Total Attacks" value={dashboardModel.totalAttacks} trend={dashboardModel.latestThreat} data={attackTrend} tone={dashboardModel.totalAttacks ? "warning" : "success"} />
            <StatCard title="Successful / Blocked" value={`${dashboardModel.successfulAttacks}/${dashboardModel.blockedAttacks}`} trend="attack outcomes" data={attackTrend} tone={dashboardModel.successfulAttacks ? "critical" : "protected"} />
          </div>
          <div className="mt-3 grid gap-3 lg:grid-cols-[1.4fr_0.8fr]">
            <DashboardInfoCard title="Latest Event" value={dashboardModel.latestEvent} tone={dashboardModel.tone} />
            <DashboardInfoCard title="Latest Threat" value={dashboardModel.latestThreat || "None"} tone={dashboardModel.latestThreat && dashboardModel.latestThreat !== "None" ? dashboardModel.tone : "success"} />
          </div>
        </div>
        <SecurityEventsPanel events={events.slice(0, 4)} />
      </div>

      <div className="grid grid-cols-12 gap-5">
        <div className="col-span-12 xl:col-span-5">
          <VehicleUnitCard scenario={dashboardScenario} dashboardModel={dashboardModel} />
        </div>
        <div className="col-span-12 md:col-span-6 xl:col-span-3">
          <IntegrityCard />
        </div>
        <div className="col-span-12 md:col-span-6 xl:col-span-2">
          <GaugeCard scenario={dashboardScenario} />
        </div>
        <div className="col-span-12 xl:col-span-2">
          <DetectionSummary dashboardModel={dashboardModel} />
        </div>
        <div className="col-span-12 xl:col-span-8">
          <PacketTimeline />
        </div>
        <div className="col-span-12 xl:col-span-4">
          <PremiumCard title="Response Latency" helper="Relay attack simulations move beyond the trusted 120 ms response window.">
            <ChartBox height="h-72">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={timeline}>
                  <defs>
                    <linearGradient id="latencyFill" x1="0" x2="0" y1="0" y2="1">
                      <stop offset="0%" stopColor="#E4C14A" stopOpacity={0.45} />
                      <stop offset="100%" stopColor="#E4C14A" stopOpacity={0.03} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid stroke="var(--color-chart-grid)" vertical={false} />
                  <XAxis dataKey="time" stroke="var(--color-chart-axis)" tickLine={false} axisLine={false} tick={{ fontSize: 11 }} />
                  <YAxis stroke="var(--color-chart-axis)" tickLine={false} axisLine={false} tick={{ fontSize: 11 }} />
                  <Tooltip content={<ChartTooltip />} />
                  <Area type="monotone" dataKey="latency" name="Response time" stroke="#E4C14A" fill="url(#latencyFill)" strokeWidth={2} />
                </AreaChart>
              </ResponsiveContainer>
            </ChartBox>
          </PremiumCard>
        </div>
      </div>
    </section>
  );
}

function VehicleUnitCard({ scenario, dashboardModel }) {
  return (
    <PremiumCard title="Vehicle Unit" helper="ESP32 Vehicle Receiver">
      <div className="grid gap-5 lg:grid-cols-[1fr_190px]">
        <div>
          <div className="relative overflow-hidden rounded-[24px] border border-borderSoft bg-linen p-5">
            <div className="absolute right-5 top-5 rounded-full bg-card px-3 py-1 text-xs font-semibold text-greenOk shadow-sm">Online</div>
            <Car className="mx-auto mt-4 text-graphite" size={104} strokeWidth={1.4} />
            <div className="mt-5 grid grid-cols-3 gap-2">
              {[1, 2, 3].map((bar) => (
                <div key={bar} className="h-2 rounded-full bg-card">
                  <div className="h-2 rounded-full bg-goldSoft" style={{ width: `${60 + bar * 10}%` }} />
                </div>
              ))}
            </div>
          </div>
        </div>
        <div className="space-y-3">
          <MiniReadout label="Signal Strength" value={`${scenario.rssi} dBm`} />
          <MiniReadout label="Vehicle Status" value={dashboardModel.vehicleStatus} tone={dashboardModel.tone} />
          <MiniReadout label="Current Session" value={scenario.sessionId} mono />
          <MiniReadout label="Security Status" value={dashboardModel.securityStatus} tone={dashboardModel.tone} />
        </div>
      </div>
    </PremiumCard>
  );
}

function IntegrityCard() {
  return (
    <PremiumCard title="Signal Integrity Monitor" helper="Compact health view for RF stability and packet behavior.">
      <div className="space-y-4">
        {integrityIndicators.map((item) => (
          <div key={item.label}>
            <div className="mb-2 flex items-center justify-between text-sm">
              <span className="text-graphiteSoft">{item.label}</span>
              <span className="font-semibold text-graphite">{item.value}%</span>
            </div>
            <div className="h-2 rounded-full bg-linen">
              <div
                className={`h-2 rounded-full ${item.tone === "warning" ? "bg-amberWarn" : "bg-greenOk"}`}
                style={{ width: `${item.value}%` }}
              />
            </div>
          </div>
        ))}
      </div>
    </PremiumCard>
  );
}

function GaugeCard({ scenario }) {
  const gaugeData = [{ name: "Threat", value: scenario.threatScore, fill: scenario.severity === "CRITICAL" ? "var(--color-danger)" : "#E4C14A" }];
  return (
    <PremiumCard title="Threat Score" helper="Premium classifier visualization.">
      <div className="relative mx-auto h-44">
        <ResponsiveContainer width="100%" height="100%">
          <RadialBarChart innerRadius="72%" outerRadius="100%" data={gaugeData} startAngle={90} endAngle={-270}>
            <RadialBar dataKey="value" cornerRadius={16} background={{ fill: "#F4F1E8" }} />
          </RadialBarChart>
        </ResponsiveContainer>
        <div className="absolute inset-0 grid place-items-center text-center">
          <div>
            <p className="text-4xl font-semibold tracking-tight">{scenario.threatScore}</p>
            <p className="text-xs text-inkMuted">Threat Score</p>
          </div>
        </div>
      </div>
      <div className="mt-3 rounded-2xl bg-linen px-4 py-3 text-center">
        <p className="text-xs text-inkMuted">Detection Confidence</p>
        <p className="text-lg font-semibold">{scenario.confidence}%</p>
      </div>
    </PremiumCard>
  );
}

function DetectionSummary({ dashboardModel }) {
  const total = Math.max(1, dashboardModel.totalSimulations);
  const rows = [
    { label: "Normal Events", value: Math.round((dashboardModel.normalEvents / total) * 100), color: "bg-greenOk" },
    { label: "Successful Attacks", value: Math.round((dashboardModel.successfulAttacks / total) * 100), color: "bg-redAttack" },
    { label: "Blocked Attacks", value: Math.round((dashboardModel.blockedAttacks / total) * 100), color: "bg-[#1D4ED8]" }
  ];
  return (
    <PremiumCard title="Detection Summary" helper="Live simulation outcome mix.">
      <div className="space-y-5">
        {rows.map((row) => (
          <div key={row.label}>
            <div className="mb-2 flex justify-between text-sm">
              <span className="text-graphiteSoft">{row.label}</span>
              <span className="font-semibold">{row.value}%</span>
            </div>
            <div className="h-2 rounded-full bg-linen">
              <div className={`h-2 rounded-full ${row.color}`} style={{ width: `${row.value}%` }} />
            </div>
          </div>
        ))}
      </div>
    </PremiumCard>
  );
}

function PacketTimeline() {
  return (
    <PremiumCard title="Packet Timeline" helper="Authentication events throughout the day in a scheduling-style timeline.">
      <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
        {packetTimelineEvents.map((event) => (
          <div key={`${event.time}-${event.title}`} className="rounded-3xl border border-borderSoft bg-linen p-4 transition hover:-translate-y-1 hover:bg-card hover:shadow-lift">
            <div className="flex items-center justify-between">
              <span className="font-mono text-sm text-graphiteSoft">{event.time}</span>
              <SeverityBadge value={event.type} />
            </div>
            <h3 className="mt-4 text-base font-semibold">{event.title}</h3>
            <p className="mt-1 text-sm text-graphiteSoft">{event.detail}</p>
          </div>
        ))}
      </div>
    </PremiumCard>
  );
}

function SecurityEventsPanel({ events }) {
  return (
    <div className="rounded-[28px] border border-borderSoft bg-card p-5 shadow-soft">
      <div className="mb-5 flex items-center justify-between">
        <div>
          <p className="text-xs font-medium text-graphiteSoft">Live feed</p>
          <h2 className="text-xl font-semibold text-graphite">Security Events</h2>
        </div>
        <span className="relative flex h-3 w-3">
          <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-goldSoft opacity-40" />
          <span className="relative inline-flex h-3 w-3 rounded-full bg-goldSoft" />
        </span>
      </div>
      <div className="space-y-3">
        {!events.length && (
          <div className="rounded-3xl border border-borderSoft bg-linen p-5 text-center">
            <ShieldCheck className="mx-auto text-greenOk" size={28} />
            <p className="mt-3 text-sm font-semibold text-graphite">No simulation events yet</p>
            <p className="mt-1 text-xs text-graphiteSoft">Run a simulation to update Dashboard, Monitoring, and logs.</p>
          </div>
        )}
        {events.map((event) => (
          <div key={`${event.timestamp}-${event.packetId}`} className="rounded-3xl border border-borderSoft bg-linen p-4">
            <div className="flex items-center justify-between gap-3">
              <span className="font-mono text-xs font-medium text-graphiteSoft">{event.timestamp.split(" ")[1]}</span>
              <SeverityBadge value={event.severity} />
            </div>
            <p className="mt-3 text-sm font-semibold text-graphite">{event.event}</p>
            <p className="mt-1 font-mono text-xs font-medium text-graphiteSoft">{event.sessionId}</p>
          </div>
        ))}
      </div>
    </div>
  );
}

function Monitoring({ scenario, events, timeline, summary, theme, onToggleTheme }) {
  const [monitorFilter, setMonitorFilter] = useState("All Events");
  const [dateRange, setDateRange] = useState("Last Hour");
  const totalThreats = events.filter((event) => event.severity === "CRITICAL" || event.attackType !== "NORMAL").length;
  const blockedThreats = events.filter((event) => event.status === "BLOCKED").length;
  const maliciousUnlock = scenario.attackType !== "NORMAL" && scenario.status === "GRANTED";
  const vehicleStatus = maliciousUnlock ? "Compromised" : scenario.status === "GRANTED" ? "Unlocked" : "Protected";
  const currentRisk = scenario.fromSimulation ? scenario.threatScore : 8;
  const detectionRate = totalThreats ? Math.round((blockedThreats / totalThreats) * 100) : 100;
  const filteredEvents = events.filter((event) => {
    if (monitorFilter === "Normal Events") return event.attackType === "NORMAL";
    if (monitorFilter === "Relay Attacks") return event.attackType === "RELAY";
    if (monitorFilter === "Replay Attacks") return event.attackType === "REPLAY";
    if (monitorFilter === "Blocked Events") return event.status === "BLOCKED";
    if (monitorFilter === "Successful Attacks") return event.status === "GRANTED" && event.attackType !== "NORMAL";
    return true;
  });
  const recentThreat = events.find((event) => event.attackType !== "NORMAL") || events[0];
  const distribution = [
    { name: "Normal", value: events.filter((event) => event.attackType === "NORMAL").length || 1, color: "var(--color-success)" },
    { name: "Relay", value: events.filter((event) => event.attackType === "RELAY").length || 0, color: "var(--color-danger)" },
    { name: "Replay", value: events.filter((event) => event.attackType === "REPLAY").length || 0, color: "var(--color-warning)" }
  ];
  const monitorMetrics = [
    ["System Status", "Online", "API and telemetry sync", Activity, "success"],
    ["Vehicle Status", vehicleStatus, scenario.sessionId, Car, maliciousUnlock ? "critical" : scenario.status === "GRANTED" ? "success" : "protected"],
    ["Active Connections", "4", "Vehicle, key fob, API, engine", RadioTower, "success"],
    ["Security Status", blockedThreats ? "Blocking" : "Protected", `${blockedThreats} blocked`, ShieldCheck, "protected"],
    ["Current Risk Score", `${currentRisk}/100`, detectionRate + "% detection rate", Gauge, currentRisk > 70 ? "critical" : currentRisk > 35 ? "warning" : "success"]
  ];

  return (
    <section className="page-enter space-y-5">
      <PageHeading title="Monitoring" subtitle="Live SOC view for Passive Keyless Entry communication, attack attempts, protection state, and security events." theme={theme} onToggleTheme={onToggleTheme} />

      <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-5">
        {monitorMetrics.map(([title, value, helper, Icon, tone]) => (
          <div key={title} className="rounded-[24px] border border-borderSoft bg-card p-4 shadow-sm">
            <div className="flex items-start justify-between gap-3">
              <div>
                <p className="text-xs font-medium text-graphiteSoft">{title}</p>
                <p className={`mt-2 text-2xl font-semibold ${textTone(tone)}`}>{value}</p>
              </div>
              <div className={`grid h-11 w-11 place-items-center rounded-2xl ${toneBoxClass(tone)}`}>
                <Icon size={20} />
              </div>
            </div>
            <p className="mt-3 truncate text-xs text-graphiteSoft">{helper}</p>
          </div>
        ))}
      </div>

      <div className="grid gap-5 xl:grid-cols-[1fr_420px]">
        <PremiumCard title="Live Monitoring Visualization" helper="Continuous communication map for vehicle, key fob, security layer, and threat engine.">
          <MonitoringMap scenario={scenario} />
        </PremiumCard>
        <PremiumCard title="Real-Time Event Feed" helper="Latest security events with source, status, and severity.">
          <div className="max-h-[460px] space-y-3 overflow-y-auto pr-1">
            {events.length === 0 ? (
              <ProtectedEmptyState />
            ) : (
              events.slice(0, 8).map((event) => <MonitoringFeedItem key={`${event.timestamp}-${event.packetId}`} event={event} />)
            )}
          </div>
        </PremiumCard>
      </div>

      <div className="grid gap-5 xl:grid-cols-[1.2fr_0.8fr]">
        <PremiumCard title="Recent Events" helper="Filter monitoring events by attack type, outcome, and time range.">
          <div className="mb-4 flex flex-col gap-3 xl:flex-row xl:items-center xl:justify-between">
            <div className="flex flex-wrap gap-2">
              {["All Events", "Normal Events", "Relay Attacks", "Replay Attacks", "Blocked Events", "Successful Attacks"].map((filter) => (
                <button key={filter} onClick={() => setMonitorFilter(filter)} className={`rounded-full px-3 py-2 text-xs font-semibold transition ${monitorFilter === filter ? "bg-darkPanel text-white" : "bg-linen text-graphiteSoft hover:bg-card"}`}>
                  {filter}
                </button>
              ))}
            </div>
            <select value={dateRange} onChange={(event) => setDateRange(event.target.value)} className="control-field xl:w-44">
              {["Last Hour", "Last Day", "Last Week", "Custom"].map((range) => <option key={range}>{range}</option>)}
            </select>
          </div>
          <MonitoringEventsTable events={filteredEvents} />
        </PremiumCard>

        <PremiumCard title="Threat Analysis" helper="Detection confidence, attack distribution, and risk movement.">
          <div className="grid gap-3 sm:grid-cols-2">
            <LargeMetric value={currentRisk > 70 ? "High" : currentRisk > 35 ? "Elevated" : "Low"} label="Threat Level" tone={currentRisk > 70 ? "critical" : currentRisk > 35 ? "warning" : "success"} />
            <LargeMetric value={`${scenario.confidence}%`} label="Detection Confidence" tone="protected" />
            <LargeMetric value={recentThreat?.attackType || "NORMAL"} label="Most Recent Threat" tone={recentThreat?.attackType === "NORMAL" ? "success" : "warning"} />
            <LargeMetric value={blockedThreats ? "Active" : "Standby"} label="Active Protection State" tone="protected" />
          </div>
          <div className="mt-5 grid gap-5">
            <ChartBox height="h-52">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie data={distribution} dataKey="value" nameKey="name" innerRadius={46} outerRadius={78} paddingAngle={4}>
                    {distribution.map((entry) => <Cell key={entry.name} fill={entry.color} />)}
                  </Pie>
                  <Tooltip content={<ChartTooltip />} />
                </PieChart>
              </ResponsiveContainer>
            </ChartBox>
            <ChartBox height="h-44">
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={timeline}>
                  <CartesianGrid stroke="var(--color-chart-grid)" vertical={false} />
                  <XAxis dataKey="time" tickLine={false} axisLine={false} stroke="var(--color-chart-axis)" tick={{ fontSize: 11 }} />
                  <YAxis tickLine={false} axisLine={false} stroke="var(--color-chart-axis)" tick={{ fontSize: 11 }} />
                  <Tooltip content={<ChartTooltip />} />
                  <Line type="monotone" dataKey="threat" stroke="var(--color-danger)" strokeWidth={2.5} dot={false} />
                  <Line type="monotone" dataKey="confidence" stroke="#1D4ED8" strokeWidth={2.5} dot={false} />
                </LineChart>
              </ResponsiveContainer>
            </ChartBox>
          </div>
        </PremiumCard>
      </div>

      <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-6">
        <MonitoringStat title="Total Events" value={events.length} tone="success" />
        <MonitoringStat title="Total Threats" value={totalThreats} tone={totalThreats ? "warning" : "success"} />
        <MonitoringStat title="Threats Blocked" value={blockedThreats} tone="protected" />
        <MonitoringStat title="Detection Rate" value={`${detectionRate}%`} tone="protected" />
        <MonitoringStat title="Avg Response Time" value={`${scenario.responseTime} ms`} tone={scenario.responseTime > 300 ? "critical" : "success"} />
        <MonitoringStat title="Risk Score" value={`${currentRisk}/100`} tone={currentRisk > 70 ? "critical" : currentRisk > 35 ? "warning" : "success"} />
      </div>
    </section>
  );
}

function MonitoringMap({ scenario }) {
  const isAttack = scenario.attackType !== "NORMAL";
  const isBlocked = scenario.status === "BLOCKED";
  const pathTone = isBlocked ? "bg-[#1D4ED8]" : isAttack ? "bg-redAttack" : "bg-greenOk";

  return (
    <div className="rounded-[26px] border border-borderSoft bg-linen p-5">
      <div className="grid items-center gap-4 md:grid-cols-[1fr_120px_1fr_120px_1fr]">
        <MapNode icon={Car} title="Vehicle" subtitle={scenario.status === "GRANTED" ? "Access granted" : "Locked"} tone={isAttack && !isBlocked ? "critical" : "protected"} />
        <MapSignal tone={pathTone} label={isAttack ? "challenge" : "challenge"} />
        <MapNode icon={KeyRound} title="Key Fob" subtitle="Authenticated device" tone="success" />
        <MapSignal tone={isBlocked ? "bg-[#1D4ED8]" : isAttack ? "bg-amberWarn" : "bg-greenOk"} label={isAttack ? "interference" : "response"} />
        <MapNode icon={ShieldCheck} title="Security Layer" subtitle={isBlocked ? "Blocked" : "Validated"} tone={isBlocked ? "protected" : isAttack ? "warning" : "success"} />
      </div>
      <div className="mt-5 grid gap-4 md:grid-cols-[1fr_1fr_1fr]">
        <MapNode icon={RadioTower} title={scenario.attackType === "RELAY" ? "Relay Path" : "RF Channel"} subtitle={scenario.attackType === "RELAY" ? "Distance anomaly watched" : "Continuous scan"} tone={scenario.attackType === "RELAY" ? "warning" : "success"} />
        <MapNode icon={Database} title={scenario.attackType === "REPLAY" ? "Captured Signal" : "Packet Memory"} subtitle={scenario.attackType === "REPLAY" ? "Stale response checked" : "Signatures tracked"} tone={scenario.attackType === "REPLAY" ? "warning" : "protected"} />
        <MapNode icon={Cpu} title="Threat Engine" subtitle={`${scenario.confidence}% confidence`} tone={isBlocked ? "protected" : isAttack ? "critical" : "success"} />
      </div>
    </div>
  );
}

function MapNode({ icon: Icon, title, subtitle, tone }) {
  return (
    <div className={`rounded-[22px] border p-4 text-center ${toneBoxClass(tone)}`}>
      <div className="mx-auto grid h-12 w-12 place-items-center rounded-2xl bg-white/60">
        <Icon size={24} />
      </div>
      <p className="mt-3 text-sm font-semibold">{title}</p>
      <p className="mt-1 text-xs opacity-80">{subtitle}</p>
    </div>
  );
}

function MapSignal({ tone, label }) {
  return (
    <div className="flex flex-col items-center gap-2">
      <div className="relative h-2 w-full overflow-hidden rounded-full bg-card">
        <div className={`absolute inset-y-0 left-0 w-1/2 rounded-full ${tone} pkes-signal`} />
      </div>
      <span className="text-xs font-semibold text-graphiteSoft">{label}</span>
    </div>
  );
}

function MonitoringFeedItem({ event }) {
  const Icon = event.attackType === "NORMAL" ? ShieldCheck : event.attackType === "RELAY" ? RadioTower : History;
  const tone = event.status === "BLOCKED" ? "protected" : event.attackType === "NORMAL" ? "success" : "critical";

  return (
    <div className="rounded-2xl border border-borderSoft bg-linen p-4">
      <div className="flex items-start gap-3">
        <div className={`grid h-10 w-10 place-items-center rounded-2xl ${toneBoxClass(tone)}`}>
          <Icon size={18} />
        </div>
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-mono text-xs text-graphiteSoft">{event.timestamp?.split(" ")[1] || "Live"}</span>
            <SeverityBadge value={event.severity} />
            <StatusPill value={event.status} />
          </div>
          <p className="mt-2 text-sm font-semibold text-graphite">
            {event.attackType === "NORMAL" ? "Normal Communication" : event.status === "BLOCKED" ? `${event.attackType} Attack Blocked` : `${event.attackType} Attack Successful`}
          </p>
          <p className="mt-1 text-xs text-graphiteSoft">Source: Vehicle receiver | {event.event}</p>
        </div>
      </div>
    </div>
  );
}

function MonitoringEventsTable({ events }) {
  if (!events.length) return <ProtectedEmptyState />;

  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[780px] text-left text-sm">
        <thead>
          <tr className="border-b border-borderSoft text-xs text-inkMuted">
            {["Time", "Event Type", "Severity", "Status", "Source", "Response"].map((header) => <th key={header} className="px-3 py-3 font-medium">{header}</th>)}
          </tr>
        </thead>
        <tbody>
          {events.slice(0, 12).map((event) => (
            <tr key={`${event.timestamp}-${event.packetId}`} className="border-b border-borderSoft transition hover:bg-linen">
              <td className="px-3 py-3 font-mono text-xs text-graphiteSoft">{event.timestamp?.split(" ")[1] || event.timestamp}</td>
              <td className="px-3 py-3 font-semibold">{event.attackType === "NORMAL" ? "Normal Communication" : `${event.attackType} Attack`}</td>
              <td className="px-3 py-3"><SeverityBadge value={event.severity} /></td>
              <td className="px-3 py-3"><StatusPill value={event.status} /></td>
              <td className="px-3 py-3 text-graphiteSoft">Vehicle Receiver</td>
              <td className="px-3 py-3">{event.responseTime} ms</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function ProtectedEmptyState() {
  return (
    <div className="rounded-[24px] border border-borderSoft bg-linen p-6 text-center">
      <ShieldCheck className="mx-auto text-greenOk" size={34} />
      <h3 className="mt-3 text-lg font-semibold">System Protected</h3>
      <p className="mt-1 text-sm text-graphiteSoft">No active threats. Monitoring running normally.</p>
    </div>
  );
}

function MonitoringStat({ title, value, tone }) {
  return (
    <div className="rounded-[22px] border border-borderSoft bg-card p-4 shadow-sm">
      <p className="text-xs font-medium text-graphiteSoft">{title}</p>
      <p className={`mt-2 text-2xl font-semibold ${textTone(tone)}`}>{value}</p>
    </div>
  );
}

function SimulationConsole({ simulationState, form, setForm, isRunning, activeFlowStep, simulationError, onRun, onReset, theme, onToggleTheme }) {
  const modeMeta = simulationModeOptions.find((option) => option.value === form.mode) || simulationModeOptions[0];
  const isAttackMode = form.mode !== "normal";
  const effectiveProtection = form.protectionEnabled;
  const latestResult = simulationState.latestResult;
  const resultTone = latestResult?.resultType === "successful" ? "critical" : latestResult?.resultType === "blocked" ? "protected" : "success";

  function updateForm(key, value) {
    setForm((current) => {
      const next = { ...current, [key]: value };
      return next;
    });
  }

  return (
    <section className="page-enter space-y-5">
      <PageHeading title="PKES Communication Simulation" subtitle="Visualize legitimate key fob communication, relay attacks, and replay attacks with safe dummy signals." theme={theme} onToggleTheme={onToggleTheme} />

      <div className="rounded-[28px] border border-borderSoft bg-card p-5 shadow-soft">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-start lg:justify-between">
          <div className="min-w-0">
            <h2 className="text-lg font-semibold tracking-tight">Simulation Controls</h2>
            <p className="mt-1 max-w-3xl text-sm leading-6 text-graphiteSoft">{modeMeta.helper}</p>
          </div>
          <div className={`grid h-11 w-11 shrink-0 place-items-center rounded-2xl ${effectiveProtection ? "bg-[#E8F2FF] text-[#1D4ED8]" : "bg-[#FEE2E2] text-[#B42318]"}`}>
            {effectiveProtection ? <ShieldCheck size={20} /> : <ShieldAlert size={20} />}
          </div>
        </div>

        {simulationError && (
          <div className="mt-4 rounded-2xl border border-redAttack bg-[#FEE2E2] px-4 py-3 text-sm font-semibold text-[#B42318]">
            {simulationError}
          </div>
        )}

        <div className="mt-5 grid gap-4 lg:grid-cols-[minmax(260px,1.3fr)_minmax(220px,0.9fr)_minmax(220px,0.9fr)_minmax(220px,0.9fr)]">
          <ControlGroup label="Simulation Type">
            <select value={form.mode} onChange={(event) => updateForm("mode", event.target.value)} className="control-field">
              {simulationModeOptions.map((option) => (
                <option key={option.value} value={option.value}>{option.label}</option>
              ))}
            </select>
          </ControlGroup>

          <ControlGroup label="Severity">
            <select disabled={!isAttackMode} value={form.severity} onChange={(event) => updateForm("severity", event.target.value)} className="control-field disabled:opacity-60">
              {severityOptions.map((option) => <option key={option}>{option}</option>)}
            </select>
          </ControlGroup>

          <ControlGroup label="Speed">
            <select value={form.speed} onChange={(event) => updateForm("speed", event.target.value)} className="control-field">
              {speedOptions.map((option) => <option key={option.value} value={option.value}>{option.label}</option>)}
            </select>
          </ControlGroup>

          <label className="flex min-h-[72px] items-center justify-between gap-4 rounded-2xl border border-borderSoft bg-linen px-4 py-3">
            <span className="min-w-0">
              <span className="block text-sm font-semibold text-graphite">Protection Layer</span>
              <span className="block text-xs leading-5 text-graphiteSoft">{effectiveProtection ? "Timing and stale-signal checks enabled." : "Relay/replay attempts can unlock dummy vehicle."}</span>
            </span>
            <button
              type="button"
              onClick={() => updateForm("protectionEnabled", !form.protectionEnabled)}
              className={`relative h-7 w-12 shrink-0 rounded-full transition ${effectiveProtection ? "bg-[#1D4ED8]" : "bg-redAttack"} disabled:cursor-not-allowed disabled:opacity-80`}
              aria-label="Toggle protection"
              aria-pressed={effectiveProtection}
            >
              <span className={`absolute top-1 h-5 w-5 rounded-full bg-white transition ${effectiveProtection ? "left-6" : "left-1"}`} />
            </button>
          </label>
        </div>

        <div className="mt-4 grid gap-3 sm:grid-cols-2">
          <button onClick={onRun} disabled={isRunning} className="flex min-h-11 items-center justify-center gap-2 rounded-2xl bg-darkPanel px-4 py-3 text-sm font-semibold text-white shadow-sm transition hover:-translate-y-0.5 disabled:cursor-not-allowed disabled:opacity-70">
            <Play size={17} />
            {isRunning ? "Running..." : "Run Simulation"}
          </button>
          <button onClick={onReset} disabled={isRunning} className="flex min-h-11 items-center justify-center gap-2 rounded-2xl border border-borderSoft bg-linen px-4 py-3 text-sm font-semibold text-graphite transition hover:-translate-y-0.5 disabled:cursor-not-allowed disabled:opacity-70">
            <RotateCcw size={17} />
            Reset Simulation
          </button>
        </div>
      </div>

      <SimulationMetrics metrics={simulationState.metrics} />

      <PkesVisualSimulation mode={form.mode} protectionEnabled={effectiveProtection} latestResult={latestResult} activeFlowStep={activeFlowStep} isRunning={isRunning} />

      <SimulationFlow mode={form.mode} protectionEnabled={effectiveProtection} latestResult={latestResult} activeFlowStep={activeFlowStep} isRunning={isRunning} />

      {latestResult && (
        <div className={`rounded-[28px] border-2 bg-card p-5 shadow-soft ${resultTone === "critical" ? "border-redAttack simulation-alert" : resultTone === "protected" ? "border-[#1D4ED8]" : "border-greenOk"}`}>
          <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
            <div className="min-w-0">
              <h2 className="text-xl font-semibold tracking-tight">{latestResult.eventType}</h2>
              <p className="mt-1 break-words text-sm leading-6 text-graphiteSoft">{latestResult.message}</p>
            </div>
            <div className="flex flex-wrap gap-2">
              <StatusPill value={latestResult.result} />
              <SeverityBadge value={latestResult.riskLevel} />
            </div>
          </div>
        </div>
      )}

      <div className="grid gap-5 xl:grid-cols-[1fr_520px]">
        <SimulatedDataPanel data={simulationState.data} latestResult={latestResult} />
        <SimulationLogs logs={simulationState.logs} />
      </div>
    </section>
  );
}

function ControlGroup({ label, children }) {
  return (
    <label className="block">
      <span className="text-sm font-semibold text-graphite">{label}</span>
      <div className="mt-2">{children}</div>
    </label>
  );
}

function SimulationMetrics({ metrics }) {
  const items = [
    ["Total Simulations", metrics.totalSimulations, "success"],
    ["Normal Events", metrics.normalEvents, "success"],
    ["Relay Attacks", metrics.relayAttacks, "warning"],
    ["Replay Attacks", metrics.replayAttacks, "warning"],
    ["Attacks Successful", metrics.attacksSuccessful, "critical"],
    ["Attacks Blocked", metrics.attacksBlocked, "protected"],
    ["Current Risk Score", `${metrics.currentRiskScore}/100`, metrics.currentRiskScore > 60 ? "critical" : metrics.currentRiskScore > 30 ? "warning" : "success"],
    ["Protection Status", metrics.protectionStatus, metrics.protectionStatus === "OFF" ? "critical" : "protected"]
  ];

  return (
    <div className="grid items-stretch gap-3 sm:grid-cols-2 xl:grid-cols-4">
      {items.map(([label, value, tone]) => (
        <div key={label} className="flex min-h-[104px] flex-col justify-between rounded-[22px] border border-borderSoft bg-card p-4 shadow-sm">
          <p className="text-xs font-medium text-graphiteSoft">{label}</p>
          <p className={`mt-2 break-words text-2xl font-semibold tracking-tight ${textTone(tone)}`}>{value}</p>
        </div>
      ))}
    </div>
  );
}

function PkesVisualSimulation({ mode, protectionEnabled, latestResult, activeFlowStep, isRunning }) {
  const isRelay = mode === "relay";
  const isReplay = mode === "replay";
  const blocked = latestResult?.resultType === "blocked";
  const successful = latestResult?.resultType === "successful";
  const vehicleUnlocked = latestResult?.resultType === "normal" || successful;
  const signalTone = successful ? "bg-redAttack" : blocked ? "bg-[#1D4ED8]" : "bg-greenOk";
  const sequence = isRelay
    ? [
        { type: "node", icon: Car, title: "Vehicle", subtitle: vehicleUnlocked ? "Unlocked" : "Locked", tone: successful ? "critical" : "success" },
        { type: "signal", label: "Signal Relayed", tone: signalTone, index: 1 },
        { type: "node", icon: RadioTower, title: "Relay Device 1", subtitle: "Near vehicle", tone: "critical" },
        { type: "signal", label: "Distance Bypass", tone: signalTone, index: 2 },
        { type: "node", icon: RadioTower, title: "Relay Device 2", subtitle: "Near key fob", tone: "critical" },
        { type: "signal", label: "Forwarded response", tone: signalTone, index: 3 },
        { type: "node", icon: KeyRound, title: "Key Fob", subtitle: "Far away", tone: successful ? "critical" : blocked ? "protected" : "success" }
      ]
    : isReplay
      ? [
          { type: "node", icon: KeyRound, title: "Key Fob", subtitle: "Previous valid signal", tone: "success" },
          { type: "signal", label: "Signal Captured", tone: "bg-amberWarn", index: 1 },
          { type: "node", icon: RadioTower, title: "Recorder", subtitle: "Attacker capture", tone: "critical" },
          { type: "signal", label: "Stored Old Response", tone: "bg-amberWarn", index: 2 },
          { type: "node", icon: Database, title: "Stored Signal", subtitle: "Old response", tone: "warning" },
          { type: "signal", label: blocked ? "Replay Detected" : "Replayed Signal", tone: signalTone, index: 3 },
          { type: "node", icon: Car, title: "Vehicle", subtitle: vehicleUnlocked ? "Unlocked" : "Locked", tone: successful ? "critical" : blocked ? "protected" : "success" }
        ]
      : [
          { type: "node", icon: Car, title: "Vehicle", subtitle: vehicleUnlocked ? "Unlocked" : "Locked", tone: "success" },
          { type: "signal", label: "Challenge and response", tone: signalTone, index: 2 },
          { type: "node", icon: KeyRound, title: "Key Fob", subtitle: "Valid key fob", tone: "success" }
        ];

  return (
    <PremiumCard title="Visual Simulation Area" helper="Vehicle and key fob communication with visual-only dummy signals.">
      <div className={`min-h-[250px] overflow-hidden rounded-[26px] border p-5 ${successful ? "border-redAttack bg-[#FFF7F6]" : blocked ? "border-[#1D4ED8] bg-[#F4F8FF]" : "border-borderSoft bg-linen"}`}>
        <div className={`pkes-sequence pkes-sequence-${mode}`} role="list" aria-label="PKES communication path">
          {sequence.map((item, index) => (
            item.type === "node"
              ? <PkesNode key={`${item.title}-${index}`} icon={item.icon} title={item.title} subtitle={item.subtitle} tone={item.tone} />
              : <SignalConnector key={`${item.label}-${index}`} active={isRunning || latestResult} step={activeFlowStep} index={item.index} tone={item.tone} label={item.label} />
          ))}
        </div>

        <div className="mt-5 flex flex-wrap items-center gap-2">
          <StatusPill value={protectionEnabled ? "Protection ON" : "Protection OFF"} />
          {blocked && <StatusPill value="Attack Blocked" />}
          {successful && <StatusPill value="Malicious Access Granted" />}
          {latestResult?.resultType === "normal" && <StatusPill value="Legitimate Access Granted" />}
          {blocked && (
            <span className="inline-flex items-center gap-2 rounded-full bg-[#E8F2FF] px-3 py-1 text-xs font-semibold text-[#1D4ED8]">
              <Shield size={14} />
              Shield active
            </span>
          )}
        </div>
      </div>
    </PremiumCard>
  );
}

function PkesNode({ icon: Icon, title, subtitle, tone }) {
  const toneClass = tone === "critical" ? "border-redAttack bg-[#FEE2E2] text-[#B42318]" : tone === "protected" ? "border-[#1D4ED8] bg-[#E8F2FF] text-[#1D4ED8]" : tone === "warning" ? "border-amberWarn bg-[#FFF4D6] text-[#B7791F]" : "border-greenOk bg-[#E9F6EC] text-[#3A7D44]";

  return (
    <div className={`pkes-node rounded-[24px] border p-4 text-center shadow-sm ${toneClass}`}>
      <div className="mx-auto grid h-14 w-14 place-items-center rounded-2xl bg-white/70">
        <Icon size={28} />
      </div>
      <p className="mt-3 break-words text-sm font-semibold leading-5">{title}</p>
      <p className="mt-1 break-words text-xs leading-4 opacity-80">{subtitle}</p>
    </div>
  );
}

function SignalConnector({ active, step, index, tone, label }) {
  const shouldAnimate = active && step >= index - 1;

  return (
    <div className="pkes-connector flex flex-col items-center justify-center gap-2">
      <div className="signal-track relative h-2 w-full overflow-hidden rounded-full bg-card">
        <div className={`absolute inset-y-0 left-0 w-1/2 rounded-full ${tone} ${shouldAnimate ? "pkes-signal" : "opacity-30"}`} />
      </div>
      <span className="max-w-full break-words text-center text-xs font-semibold leading-4 text-graphiteSoft">{label}</span>
    </div>
  );
}

function buildSimulationSteps(mode, protectionEnabled) {
  const attackFinal = protectionEnabled ? "Attack Blocked" : "Malicious Access Granted";

  if (mode === "relay") {
    return [
      { label: "Vehicle sends challenge", icon: Car, tone: "success" },
      { label: "Relay device captures signal", icon: RadioTower, tone: "warning" },
      { label: "Signal forwarded to distant key fob", icon: RadioTower, tone: "warning" },
      { label: "Key fob response relayed back", icon: KeyRound, tone: "warning" },
      { label: attackFinal, icon: protectionEnabled ? ShieldCheck : ShieldAlert, tone: protectionEnabled ? "protected" : "critical" }
    ];
  }

  if (mode === "replay") {
    return [
      { label: "Valid signal captured", icon: KeyRound, tone: "warning" },
      { label: "Signal stored by attacker", icon: Database, tone: "warning" },
      { label: "Attacker replays old signal", icon: RadioTower, tone: "warning" },
      { label: "Vehicle checks signal freshness", icon: Cpu, tone: protectionEnabled ? "protected" : "warning" },
      { label: attackFinal, icon: protectionEnabled ? ShieldCheck : ShieldAlert, tone: protectionEnabled ? "protected" : "critical" }
    ];
  }

  return [
    { label: "Vehicle sends challenge", icon: Car, tone: "success" },
    { label: "Key fob receives signal", icon: KeyRound, tone: "success" },
    { label: "Key fob responds", icon: KeyRound, tone: "success" },
    { label: "Response verified", icon: ShieldCheck, tone: "protected" },
    { label: "Legitimate access granted", icon: ShieldCheck, tone: "success" }
  ];
}

function SimulationFlow({ mode, protectionEnabled, latestResult, activeFlowStep, isRunning }) {
  const flow = buildSimulationSteps(mode, protectionEnabled);
  const hasResult = Boolean(latestResult);

  return (
    <PremiumCard title="Simulation Steps" helper="Step-by-step PKES communication path for the selected scenario.">
      <div className="min-h-[132px]">
        <div className="grid items-stretch gap-3 md:grid-cols-5">
          {flow.map((step, index) => {
            const Icon = step.icon;
            const isActive = isRunning && activeFlowStep === index;
            const isComplete = hasResult || (isRunning && activeFlowStep > index);
            const isPending = !isActive && !isComplete;
            const cardTone = isPending ? "pending" : step.tone;
            return (
              <div
                key={step.label}
                className={`min-w-0 rounded-[22px] border p-4 shadow-sm transition ${simulationStepCardClass(cardTone, isActive, isComplete)}`}
              >
                <div className="flex items-start justify-between gap-3">
                  <div className={`grid h-11 w-11 shrink-0 place-items-center rounded-2xl ${simulationStepIconClass(cardTone)}`}>
                    <Icon size={18} />
                  </div>
                  <span className={`rounded-full px-2.5 py-1 text-xs font-semibold ${isActive ? "bg-goldSoft text-[#1F1F1F]" : isComplete ? "bg-card text-graphiteSoft" : "bg-linen text-graphiteSoft"}`}>
                    Step {index + 1}
                  </span>
                </div>
                <p className={`mt-4 break-words text-sm font-semibold leading-5 ${isPending ? "text-graphiteSoft" : "text-graphite"}`}>{step.label}</p>
                <p className="mt-2 text-xs font-medium text-graphiteSoft">
                  {isActive ? "Running now" : isComplete ? "Completed" : "Pending"}
                </p>
              </div>
            );
          })}
        </div>
      </div>
    </PremiumCard>
  );
}

function simulationStepCardClass(tone, isActive, isComplete) {
  const activeClass = isActive ? "ring-2 ring-goldSoft shadow-lift" : "";
  if (tone === "pending") return `border-borderSoft bg-linen/70 opacity-75 ${activeClass}`;
  if (tone === "critical") return `border-redAttack bg-[#FEE2E2] ${activeClass}`;
  if (tone === "warning") return `border-amberWarn bg-[#FFF4D6] ${activeClass}`;
  if (tone === "protected") return `border-[#1D4ED8] bg-[#E8F2FF] ${activeClass}`;
  return `border-greenOk bg-[#E9F6EC] ${activeClass || (isComplete ? "shadow-sm" : "")}`;
}

function simulationStepIconClass(tone) {
  if (tone === "critical") return "bg-white/70 text-[#B42318]";
  if (tone === "warning") return "bg-white/70 text-[#B7791F]";
  if (tone === "protected") return "bg-white/70 text-[#1D4ED8]";
  if (tone === "pending") return "bg-card text-graphiteSoft";
  return "bg-white/70 text-[#3A7D44]";
}

function SimulatedDataPanel({ data, latestResult }) {
  const fields = [
    ["Vehicle Status", data.vehicleStatus, "vehicleStatus"],
    ["Access Status", data.accessStatus, "accessStatus"],
    ["Current Event Type", data.currentEventType, "currentEventType"],
    ["Attack Type", data.attackType, "attackType"],
    ["Risk Score", `${data.riskScore}/100`, "riskScore"],
    ["Security Status", data.securityStatus, "securityStatus"],
    ["Key Fob Distance", data.keyFobDistance, "keyFobDistance"],
    ["Captured Signal", data.capturedSignal, "capturedSignal"],
    ["Last Activity", data.lastActivity, "lastActivity"]
  ];
  const compromised = data.securityStatus === "At Risk";

  return (
    <PremiumCard title="Simulated Vehicle Data" helper="Dummy vehicle state only. Successful attacks unlock the simulated vehicle; blocked attacks keep it locked.">
      <div className={`grid items-stretch gap-3 md:grid-cols-2 ${compromised ? "simulation-alert rounded-[24px]" : ""}`}>
        {fields.map(([label, value, key]) => {
          const affected = data.affectedRecord === key;
          return (
            <div key={key} className={`min-w-0 rounded-2xl border px-4 py-3 transition ${key === "lastActivity" ? "md:col-span-2" : ""} ${affected ? affectedDataClass(latestResult?.resultType) : "border-borderSoft bg-linen"}`}>
              <p className="text-xs font-medium text-graphiteSoft">{label}</p>
              <p className="mt-1 break-words text-sm font-semibold leading-6 text-graphite">{value}</p>
            </div>
          );
        })}
      </div>
    </PremiumCard>
  );
}

function SimulationLogs({ logs }) {
  return (
    <PremiumCard title="Real-Time Event Logs" helper="Each run records mode, protection state, result, and risk level.">
      <div className="max-h-[420px] space-y-2 overflow-y-auto pr-1">
        {logs.length === 0 && (
          <div className="rounded-2xl bg-linen px-4 py-3 text-sm text-graphiteSoft">No simulation logs yet. Run a simulation to generate events.</div>
        )}
        {logs.map((log) => (
          <div key={log.id} className="min-w-0 rounded-2xl border border-borderSoft bg-linen px-4 py-3">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono text-xs text-graphiteSoft">[{new Date(log.timestamp).toLocaleTimeString()}]</span>
              <StatusPill value={log.eventType} />
              <SeverityBadge value={log.riskLevel} />
            </div>
            <p className="mt-2 break-words text-sm font-semibold leading-6 text-graphite">{log.message}</p>
            <p className="mt-1 break-words text-xs leading-5 text-graphiteSoft">
              Mode: {log.simulationMode === "relay" ? "Relay Attack" : log.simulationMode === "replay" ? "Replay Attack" : "Normal Legitimate Communication"} | Protection: {log.protectionEnabled ? "ON" : "OFF"}{log.attackType ? ` | Attack: ${log.attackType}` : ""}
            </p>
          </div>
        ))}
      </div>
    </PremiumCard>
  );
}

function affectedDataClass(resultType) {
  if (resultType === "successful") return "border-redAttack bg-[#FEE2E2]";
  if (resultType === "blocked") return "border-[#1D4ED8] bg-[#E8F2FF]";
  return "border-greenOk bg-[#E9F6EC]";
}

function Analytics({ timeline, theme, onToggleTheme }) {
  return (
    <section className="page-enter space-y-5">
      <PageHeading title="Analytics" subtitle="Compact, product-grade views of threat, latency, authentication volume, and confidence." theme={theme} onToggleTheme={onToggleTheme} />
      <div className="grid gap-5 lg:grid-cols-2 xl:grid-cols-3">
        <ChartCard title="Threat Score Trend"><LineChartPanel data={timeline} dataKey="threat" color="var(--color-danger)" /></ChartCard>
        <ChartCard title="Authentication Volume"><BarChartPanel data={authVolume} dataKey="sessions" color="#E4C14A" /></ChartCard>
        <ChartCard title="RSSI Stability"><LineChartPanel data={timeline} dataKey="rssi" color="var(--color-warning)" /></ChartCard>
        <ChartCard title="Response Latency"><AreaChartPanel data={timeline} dataKey="latency" color="#E4C14A" /></ChartCard>
        <ChartCard title="Attack Distribution"><DonutChart data={attackDistribution} /></ChartCard>
        <ChartCard title="Detection Confidence"><BarChartPanel data={timeline} dataKey="confidence" color="var(--color-success)" /></ChartCard>
      </div>
    </section>
  );
}

function EventsPage({ events, filter, setFilter, search, setSearch, theme, onToggleTheme }) {
  const filteredEvents = events.filter((event) => {
    const matchesFilter = filter === "ALL" || event.severity === filter || event.status === filter;
    const haystack = `${event.sessionId} ${event.packetId} ${event.attackType} ${event.event}`.toLowerCase();
    return matchesFilter && haystack.includes(search.toLowerCase());
  });

  return (
    <section className="page-enter space-y-5">
      <PageHeading title="Events" subtitle="A polished event table for PKES authentication and attack classifications." theme={theme} onToggleTheme={onToggleTheme} />
      <PremiumCard title="Security Event Table" helper="Search by session, packet, event, or attack type.">
        <div className="mb-4 flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex flex-wrap gap-2">
            {["ALL", "INFO", "WARNING", "CRITICAL", "GRANTED", "BLOCKED"].map((item) => (
              <button
                key={item}
                onClick={() => setFilter(item)}
                className={`rounded-full px-4 py-2 text-sm font-medium transition ${filter === item ? "bg-darkPanel text-white" : "bg-linen text-graphiteSoft hover:bg-card"}`}
              >
                {item}
              </button>
            ))}
          </div>
          <label className="flex min-w-0 items-center gap-2 rounded-full border border-borderSoft bg-linen px-4 py-2 lg:w-80">
            <Search size={16} className="text-inkMuted" />
            <input
              value={search}
              onChange={(event) => setSearch(event.target.value)}
              placeholder="Search events"
              className="w-full bg-transparent text-sm outline-none placeholder:text-inkMuted"
            />
          </label>
        </div>
        <EventTable events={filteredEvents} />
      </PremiumCard>
    </section>
  );
}

function SystemStatus({ theme, onToggleTheme }) {
  const onlineCount = hardwareStatus.filter((component) => component.status === "ONLINE").length;
  const stagedCount = hardwareStatus.filter((component) => component.status === "STAGED").length;
  const healthScore = Math.round((onlineCount / hardwareStatus.length) * 100);
  const healthTone = healthScore > 85 ? "success" : healthScore > 65 ? "warning" : "critical";
  const systemMetrics = [
    { title: "Overall Health", value: `${healthScore}%`, helper: `${onlineCount}/${hardwareStatus.length} modules online`, icon: Activity, tone: healthTone },
    { title: "Vehicle Link", value: "Online", helper: "Receiver window active", icon: Car, tone: "success" },
    { title: "Protection Engine", value: "Armed", helper: "Relay/replay checks enabled", icon: ShieldCheck, tone: "protected" },
    { title: "Threat Status", value: stagedCount ? "Watch" : "Clear", helper: `${stagedCount} staged integration items`, icon: AlertTriangle, tone: stagedCount ? "warning" : "success" }
  ];

  return (
    <section className="page-enter space-y-5">
      <PageHeading title="System Status" subtitle="Operational health for PKES hardware links, backend services, detection engine, storage, protection, and alerting." theme={theme} onToggleTheme={onToggleTheme} />

      <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-4">
        {systemMetrics.map((metric) => (
          <SystemHealthCard key={metric.title} {...metric} />
        ))}
      </div>

      <div className="grid gap-5 xl:grid-cols-[1fr_360px]">
        <PremiumCard title="Service Health Map" helper="Module readiness across the simulated vehicle access monitoring stack.">
          <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
            {hardwareStatus.map((component) => (
              <SystemModuleCard key={component.name} component={component} />
            ))}
          </div>
        </PremiumCard>

        <div className="space-y-5">
          <PremiumCard title="Operations Summary" helper="Current system posture and action guidance.">
            <div className="space-y-3">
              <StatusAlert icon={ShieldCheck} title="Protection Active" detail="Distance anomaly and stale-signal validation are enabled." tone="protected" />
              <StatusAlert icon={Car} title="Vehicle Receiver Online" detail="PKES receiver is available for challenge-response monitoring." tone="success" />
              <StatusAlert icon={AlertTriangle} title="Integration Watch" detail={`${stagedCount} module${stagedCount === 1 ? "" : "s"} marked staged; verify before live demonstration.`} tone={stagedCount ? "warning" : "success"} />
            </div>
          </PremiumCard>

          <PremiumCard title="Health Indicators" helper="Compact operational indicators for presentation readiness.">
            <div className="space-y-4">
              <HealthMeter label="Hardware Links" value={100} tone="success" />
              <HealthMeter label="Detection Pipeline" value={92} tone="protected" />
              <HealthMeter label="Data Logging" value={stagedCount ? 68 : 95} tone={stagedCount ? "warning" : "success"} />
              <HealthMeter label="Alert Readiness" value={88} tone="protected" />
            </div>
          </PremiumCard>
        </div>
      </div>

      <PremiumCard title="Module Inventory" helper="Detailed status cards with health states, ownership group, and operational notes.">
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
        {hardwareStatus.map((component) => {
          const Icon = componentIconMap[component.name] || Cpu;
          const tone = component.status === "ONLINE" ? "success" : component.status === "STAGED" ? "warning" : "critical";
          return (
            <div key={component.name} className="rounded-[26px] border border-borderSoft bg-linen p-5 shadow-sm transition hover:-translate-y-1 hover:bg-card hover:shadow-lift">
              <div className="flex items-start justify-between gap-4">
                <div className={`grid h-12 w-12 place-items-center rounded-2xl ${toneBoxClass(tone)}`}>
                  <Icon size={21} />
                </div>
                <StatusPill value={component.status === "STAGED" ? "Staged" : component.status} />
              </div>
              <p className="mt-5 text-sm text-inkMuted">{component.group}</p>
              <h3 className="mt-1 text-xl font-semibold">{component.name}</h3>
              <p className="mt-3 text-sm leading-6 text-graphiteSoft">{component.detail}</p>
              <div className="mt-4 flex items-center gap-2 text-xs font-semibold text-graphiteSoft">
                <span className={`h-2.5 w-2.5 rounded-full ${tone === "success" ? "bg-greenOk" : tone === "warning" ? "bg-amberWarn" : "bg-redAttack"}`} />
                {tone === "success" ? "Healthy" : tone === "warning" ? "Requires validation" : "Needs attention"}
              </div>
            </div>
          );
        })}
        </div>
      </PremiumCard>
    </section>
  );
}

function SystemHealthCard({ title, value, helper, icon: Icon, tone }) {
  return (
    <div className="rounded-[24px] border border-borderSoft bg-card p-4 shadow-sm transition hover:-translate-y-0.5 hover:shadow-lift">
      <div className="flex items-start justify-between gap-3">
        <div>
          <p className="text-xs font-medium text-graphiteSoft">{title}</p>
          <p className={`mt-2 text-2xl font-semibold ${textTone(tone)}`}>{value}</p>
        </div>
        <div className={`grid h-11 w-11 place-items-center rounded-2xl ${toneBoxClass(tone)}`}>
          <Icon size={20} />
        </div>
      </div>
      <p className="mt-3 text-xs leading-5 text-graphiteSoft">{helper}</p>
    </div>
  );
}

function SystemModuleCard({ component }) {
  const Icon = componentIconMap[component.name] || Cpu;
  const tone = component.status === "ONLINE" ? "success" : component.status === "STAGED" ? "warning" : "critical";

  return (
    <div className="rounded-[24px] border border-borderSoft bg-linen p-4">
      <div className="flex items-center gap-3">
        <div className={`grid h-11 w-11 place-items-center rounded-2xl ${toneBoxClass(tone)}`}>
          <Icon size={19} />
        </div>
        <div className="min-w-0 flex-1">
          <p className="truncate text-sm font-semibold text-graphite">{component.name}</p>
          <p className="text-xs text-graphiteSoft">{component.group}</p>
        </div>
        <span className={`h-2.5 w-2.5 rounded-full ${tone === "success" ? "bg-greenOk" : tone === "warning" ? "bg-amberWarn" : "bg-redAttack"}`} />
      </div>
      <p className="mt-3 text-sm leading-6 text-graphiteSoft">{component.detail}</p>
    </div>
  );
}

function StatusAlert({ icon: Icon, title, detail, tone }) {
  return (
    <div className={`rounded-2xl border p-4 ${toneBoxClass(tone)}`}>
      <div className="flex items-start gap-3">
        <div className="grid h-9 w-9 shrink-0 place-items-center rounded-xl bg-white/60">
          <Icon size={17} />
        </div>
        <div>
          <p className="text-sm font-semibold">{title}</p>
          <p className="mt-1 text-xs leading-5 opacity-80">{detail}</p>
        </div>
      </div>
    </div>
  );
}

function HealthMeter({ label, value, tone }) {
  const barClass = tone === "critical" ? "bg-redAttack" : tone === "warning" ? "bg-amberWarn" : tone === "protected" ? "bg-[#1D4ED8]" : "bg-greenOk";

  return (
    <div>
      <div className="mb-2 flex items-center justify-between gap-3 text-sm">
        <span className="font-medium text-graphite">{label}</span>
        <span className={`font-semibold ${textTone(tone)}`}>{value}%</span>
      </div>
      <div className="h-2.5 overflow-hidden rounded-full bg-linen">
        <div className={`h-full rounded-full ${barClass}`} style={{ width: `${value}%` }} />
      </div>
    </div>
  );
}

function SettingsPage({ theme, onToggleTheme, user, onLogout }) {
  const [activeSection, setActiveSection] = useState("General");
  const didInitializeSettings = useRef(false);
  const [settingsState, setSettingsState] = useState(() => {
    try {
      return { ...defaultSecuritySettings, ...JSON.parse(localStorage.getItem("pkes-settings") || "{}") };
    } catch (error) {
      return defaultSecuritySettings;
    }
  });
  const [savedSettings, setSavedSettings] = useState(settingsState);
  const [saveStatus, setSaveStatus] = useState("");
  const hasUnsavedChanges = JSON.stringify(settingsState) !== JSON.stringify(savedSettings);

  useEffect(() => {
    if (!didInitializeSettings.current) {
      didInitializeSettings.current = true;
      return;
    }

    if (!settingsState.autoSave) return;

    localStorage.setItem("pkes-settings", JSON.stringify(settingsState));
    setSavedSettings(settingsState);
    setSaveStatus("Settings auto-saved.");
    const timeoutId = window.setTimeout(() => setSaveStatus(""), 1600);
    return () => window.clearTimeout(timeoutId);
  }, [settingsState]);

  function updateSetting(key, value) {
    setSettingsState((current) => ({ ...current, [key]: value }));
    setSaveStatus("");
  }

  function saveSettings() {
    localStorage.setItem("pkes-settings", JSON.stringify(settingsState));
    setSavedSettings(settingsState);
    setSaveStatus("Settings saved successfully.");
    window.setTimeout(() => setSaveStatus(""), 2400);
  }

  function resetSettings() {
    setSettingsState(defaultSecuritySettings);
    localStorage.setItem("pkes-settings", JSON.stringify(defaultSecuritySettings));
    setSavedSettings(defaultSecuritySettings);
    setSaveStatus("Settings restored to defaults.");
    window.setTimeout(() => setSaveStatus(""), 2400);
  }

  return (
    <section className="page-enter space-y-5">
      <PageHeading title="Settings" subtitle="Enterprise security management for protection policies, simulation defaults, monitoring behavior, notifications, appearance, and account controls." theme={theme} onToggleTheme={onToggleTheme} />

      {(hasUnsavedChanges || saveStatus) && (
        <div className={`rounded-2xl border px-4 py-3 text-sm font-semibold ${saveStatus ? "border-greenOk bg-[#E9F6EC] text-[#3A7D44]" : "border-amberWarn bg-[#FFF4D6] text-[#B7791F]"}`}>
          {saveStatus || "You have unsaved settings changes."}
        </div>
      )}

      <div className="grid gap-5 xl:grid-cols-[280px_1fr]">
        <aside className="rounded-[28px] border border-borderSoft bg-card p-3 shadow-soft">
          <nav className="space-y-1">
            {settingsSections.map(([section, Icon]) => (
              <button
                key={section}
                onClick={() => setActiveSection(section)}
                className={`flex w-full items-center gap-3 rounded-2xl px-3 py-3 text-left text-sm font-semibold transition ${activeSection === section ? "bg-darkPanel text-white" : "text-graphiteSoft hover:bg-linen hover:text-graphite"}`}
              >
                <Icon size={17} />
                {section}
              </button>
            ))}
          </nav>
        </aside>

        <div className="space-y-5">
          <SettingsSection section={activeSection} settings={settingsState} updateSetting={updateSetting} user={user} onLogout={onLogout} onToggleTheme={onToggleTheme} />
          <div className="flex flex-col gap-3 rounded-[24px] border border-borderSoft bg-card p-4 shadow-sm sm:flex-row sm:items-center sm:justify-between">
            <p className="text-sm text-graphiteSoft">Changes are stored in local storage and persist after page refresh. Auto-save follows the General setting.</p>
            <div className="flex gap-2">
              <button onClick={resetSettings} className="rounded-2xl border border-borderSoft bg-linen px-4 py-2 text-sm font-semibold text-graphite transition hover:-translate-y-0.5">Reset</button>
              <button onClick={saveSettings} className="rounded-2xl bg-darkPanel px-4 py-2 text-sm font-semibold text-white transition hover:-translate-y-0.5">Save Changes</button>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}

function SettingsSection({ section, settings, updateSetting, user, onLogout, onToggleTheme }) {
  if (section === "General") {
    return (
      <SettingsPanel title="General Settings" helper="Core workspace identity and operating preferences.">
        <div className="grid gap-4 md:grid-cols-2">
          <SettingsInput label="Platform Name" value={settings.platformName} onChange={(value) => updateSetting("platformName", value)} />
          <SettingsInput label="Environment Name" value={settings.environmentName} onChange={(value) => updateSetting("environmentName", value)} />
          <SettingsSelect label="Time Zone" value={settings.timeZone} options={["Asia/Karachi", "UTC", "America/New_York", "Europe/London"]} onChange={(value) => updateSetting("timeZone", value)} />
          <SettingsSelect label="Language" value={settings.language} options={["English", "Urdu", "Arabic", "French"]} onChange={(value) => updateSetting("language", value)} />
          <SettingsToggle title="Auto Save Preferences" helper="Automatically remember control panel changes." checked={settings.autoSave} onChange={(value) => updateSetting("autoSave", value)} />
        </div>
      </SettingsPanel>
    );
  }

  if (section === "Security") {
    return (
      <SettingsPanel title="Security Settings" helper="Tune protection coverage and threat detection sensitivity.">
        <div className="space-y-4">
          <SettingsToggle title="Protection Status" helper={settings.protectionEnabled ? "Enabled" : "Disabled"} checked={settings.protectionEnabled} onChange={(value) => updateSetting("protectionEnabled", value)} />
          <SettingsSelect label="Threat Detection Sensitivity" value={settings.detectionSensitivity} options={["Low", "Medium", "High", "Maximum"]} onChange={(value) => updateSetting("detectionSensitivity", value)} />
          <div className="grid gap-3 md:grid-cols-2">
            <SettingsToggle title="Relay Attack Detection" checked={settings.relayDetection} onChange={(value) => updateSetting("relayDetection", value)} />
            <SettingsToggle title="Replay Attack Detection" checked={settings.replayDetection} onChange={(value) => updateSetting("replayDetection", value)} />
            <SettingsToggle title="Distance Anomaly Detection" checked={settings.distanceAnomaly} onChange={(value) => updateSetting("distanceAnomaly", value)} />
            <SettingsToggle title="Signal Integrity Validation" checked={settings.signalIntegrity} onChange={(value) => updateSetting("signalIntegrity", value)} />
            <SettingsToggle title="Behavioral Analysis" checked={settings.behavioralAnalysis} onChange={(value) => updateSetting("behavioralAnalysis", value)} />
          </div>
        </div>
      </SettingsPanel>
    );
  }

  if (section === "Protection Engine") {
    return (
      <SettingsPanel title="Protection Engine" helper="Automated response behavior for detected relay and replay threats.">
        <div className="grid gap-3 md:grid-cols-2">
          <SettingsToggle title="Auto Block Threats" helper="Stops suspicious access attempts before unlock." checked={settings.autoBlock} onChange={(value) => updateSetting("autoBlock", value)} />
          <SettingsToggle title="Auto Generate Incident Reports" helper="Creates a report entry after critical events." checked={settings.incidentReports} onChange={(value) => updateSetting("incidentReports", value)} />
          <SettingsToggle title="Auto Raise Risk Score" helper="Increases risk score when anomalies appear." checked={settings.autoRiskScore} onChange={(value) => updateSetting("autoRiskScore", value)} />
          <SettingsToggle title="Automatic Threat Classification" helper="Labels relay, replay, and normal traffic." checked={settings.threatClassification} onChange={(value) => updateSetting("threatClassification", value)} />
        </div>
      </SettingsPanel>
    );
  }

  if (section === "Simulation Settings") {
    return (
      <SettingsPanel title="Simulation Settings" helper="Defaults for educational PKES simulations.">
        <div className="grid gap-4 md:grid-cols-2">
          <SettingsSelect label="Default Simulation Speed" value={settings.defaultSimulationSpeed} options={["Slow", "Normal", "Fast"]} onChange={(value) => updateSetting("defaultSimulationSpeed", value)} />
          <SettingsSelect label="Default Attack Type" value={settings.defaultAttackType} options={["Relay Attack", "Replay Attack"]} onChange={(value) => updateSetting("defaultAttackType", value)} />
          <SettingsSelect label="Animation Speed" value={settings.animationSpeed} options={["Minimal", "Standard", "Advanced"]} onChange={(value) => updateSetting("animationSpeed", value)} />
          <SettingsSelect label="Log Retention" value={settings.logRetention} options={["7 days", "30 days", "90 days", "1 year"]} onChange={(value) => updateSetting("logRetention", value)} />
          <SettingsToggle title="Auto Reset Simulation" checked={settings.autoResetSimulation} onChange={(value) => updateSetting("autoResetSimulation", value)} />
        </div>
      </SettingsPanel>
    );
  }

  if (section === "Monitoring Preferences") {
    return (
      <SettingsPanel title="Monitoring Preferences" helper="Control live SOC refresh behavior and animation.">
        <div className="grid gap-4 md:grid-cols-2">
          <SettingsSelect label="Refresh Interval" value={settings.refreshInterval} options={["2 seconds", "5 seconds", "10 seconds", "30 seconds"]} onChange={(value) => updateSetting("refreshInterval", value)} />
          <SettingsToggle title="Live Monitoring" checked={settings.liveMonitoring} onChange={(value) => updateSetting("liveMonitoring", value)} />
          <SettingsToggle title="Real-Time Animation" checked={settings.realTimeAnimation} onChange={(value) => updateSetting("realTimeAnimation", value)} />
          <SettingsToggle title="Dashboard Auto Refresh" checked={settings.dashboardAutoRefresh} onChange={(value) => updateSetting("dashboardAutoRefresh", value)} />
        </div>
      </SettingsPanel>
    );
  }

  if (section === "Notifications") {
    return (
      <SettingsPanel title="Notification Settings" helper="Choose how threat alerts should appear.">
        <div className="grid gap-5 lg:grid-cols-[1fr_320px]">
          <div className="grid gap-3 md:grid-cols-2">
            <SettingsToggle title="In-App Notifications" checked={settings.inAppNotifications} onChange={(value) => updateSetting("inAppNotifications", value)} />
            <SettingsToggle title="Email Notifications" checked={settings.emailNotifications} onChange={(value) => updateSetting("emailNotifications", value)} />
            <SettingsToggle title="Critical Alerts Only" checked={settings.criticalOnly} onChange={(value) => updateSetting("criticalOnly", value)} />
            <SettingsToggle title="All Security Events" checked={settings.allSecurityEvents} onChange={(value) => updateSetting("allSecurityEvents", value)} />
          </div>
          <div className="rounded-[24px] border border-borderSoft bg-linen p-4">
            <p className="text-xs font-semibold uppercase tracking-[0.16em] text-graphiteSoft">Preview</p>
            <div className="mt-4 rounded-2xl border border-redAttack bg-[#FEE2E2] p-4 text-sm text-[#B42318]">
              Critical relay attack blocked near Vehicle Receiver. Protection engine kept vehicle locked.
            </div>
          </div>
        </div>
      </SettingsPanel>
    );
  }

  if (section === "Appearance") {
    return (
      <SettingsPanel title="Appearance Settings" helper="Adjust visual density, theme, animation level, and accent style.">
        <div className="grid gap-4 md:grid-cols-2">
          <SettingsSelect label="Theme" value={settings.themeMode} options={["Light", "Dark", "System"]} onChange={(value) => updateSetting("themeMode", value)} />
          <SettingsSelect label="Dashboard Density" value={settings.dashboardDensity} options={["Compact", "Comfortable", "Spacious"]} onChange={(value) => updateSetting("dashboardDensity", value)} />
          <SettingsSelect label="Animation Level" value={settings.animationLevel} options={["Minimal", "Standard", "Advanced"]} onChange={(value) => updateSetting("animationLevel", value)} />
          <SettingsSelect label="Accent Color" value={settings.accentColor} options={["Blue", "Green", "Purple", "Red"]} onChange={(value) => updateSetting("accentColor", value)} />
          <button onClick={onToggleTheme} className="rounded-2xl border border-borderSoft bg-linen px-4 py-3 text-sm font-semibold text-graphite transition hover:-translate-y-0.5">Toggle Current Theme</button>
        </div>
      </SettingsPanel>
    );
  }

  return (
    <SettingsPanel title="Account Settings" helper="Manage profile details and active session controls.">
      <div className="grid gap-4 md:grid-cols-2">
        <SettingsInput label="Name" value={user?.name || ""} onChange={() => {}} disabled />
        <SettingsInput label="Email" value={user?.email || ""} onChange={() => {}} disabled />
        <SettingsRow title="Role" value={user?.role || "user"} />
        <SettingsRow title="Last Login" value="Current session" />
        <button className="rounded-2xl border border-borderSoft bg-linen px-4 py-3 text-sm font-semibold text-graphite transition hover:-translate-y-0.5">Change Password</button>
        <button onClick={onLogout} className="rounded-2xl bg-redAttack px-4 py-3 text-sm font-semibold text-white transition hover:-translate-y-0.5">Logout</button>
      </div>
    </SettingsPanel>
  );
}

function SettingsPanel({ title, helper, children }) {
  return (
    <div className="rounded-[28px] border border-borderSoft bg-card p-5 shadow-soft">
      <div className="mb-5">
        <h2 className="text-xl font-semibold tracking-tight">{title}</h2>
        <p className="mt-1 text-sm leading-6 text-graphiteSoft">{helper}</p>
      </div>
      {children}
    </div>
  );
}

function SettingsInput({ label, value, onChange, disabled = false }) {
  return (
    <label className="block">
      <span className="text-sm font-semibold text-graphite">{label}</span>
      <input value={value} disabled={disabled} onChange={(event) => onChange(event.target.value)} className="control-field mt-2 disabled:opacity-70" />
    </label>
  );
}

function SettingsSelect({ label, value, options, onChange }) {
  return (
    <label className="block">
      <span className="text-sm font-semibold text-graphite">{label}</span>
      <select value={value} onChange={(event) => onChange(event.target.value)} className="control-field mt-2">
        {options.map((option) => <option key={option}>{option}</option>)}
      </select>
    </label>
  );
}

function SettingsToggle({ title, helper, checked, onChange }) {
  return (
    <label className="flex items-center justify-between gap-4 rounded-2xl border border-borderSoft bg-linen px-4 py-3">
      <span>
        <span className="block text-sm font-semibold text-graphite">{title}</span>
        {helper && <span className="text-xs text-graphiteSoft">{helper}</span>}
      </span>
      <button type="button" onClick={() => onChange(!checked)} className={`relative h-7 w-12 shrink-0 rounded-full transition ${checked ? "bg-[#1D4ED8]" : "bg-graphiteSoft"}`} aria-label={title} aria-pressed={checked}>
        <span className={`absolute top-1 h-5 w-5 rounded-full bg-white transition ${checked ? "left-6" : "left-1"}`} />
      </button>
    </label>
  );
}

function SettingsRow({ title, value }) {
  return (
    <div className="flex items-center justify-between gap-4 rounded-2xl border border-borderSoft bg-linen px-4 py-3">
      <span className="text-sm font-medium text-graphite">{title}</span>
      <span className="rounded-full border border-borderSoft bg-card px-3 py-1 text-sm font-semibold text-graphiteSoft">{value}</span>
    </div>
  );
}

function StatCard({ title, value, trend, data, tone = "success" }) {
  const color = tone === "critical" ? "var(--color-danger)" : tone === "warning" ? "var(--color-warning)" : "var(--color-success)";
  return (
    <div className={`rounded-[24px] border border-borderSoft bg-card p-4 shadow-sm transition hover:-translate-y-1 hover:shadow-lift ${trend === "Updated just now" ? "dashboard-card-updated" : ""}`}>
      <p className="text-sm text-graphiteSoft">{title}</p>
      <div className="mt-3 flex items-end justify-between gap-3">
        <p className="text-3xl font-semibold tracking-tight">{value}</p>
        <span className="rounded-full bg-linen px-2.5 py-1 text-xs font-medium text-graphiteSoft">{trend}</span>
      </div>
      <div className="mt-4 h-12">
        <ResponsiveContainer width="100%" height="100%">
          <LineChart data={data}>
            <Line type="monotone" dataKey="value" stroke={color} strokeWidth={2} dot={false} isAnimationActive />
          </LineChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
}

function DashboardInfoCard({ title, value, tone }) {
  return (
    <div className={`rounded-[24px] border border-borderSoft bg-card p-4 shadow-sm ${tone === "critical" ? "simulation-alert" : "dashboard-card-updated"}`}>
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="text-sm text-graphiteSoft">{title}</p>
          <p className={`mt-2 text-base font-semibold leading-6 ${textTone(tone)}`}>{value}</p>
        </div>
        <StatusPill value="Updated just now" />
      </div>
    </div>
  );
}

function PremiumCard({ title, helper, children }) {
  return (
    <div className="h-full rounded-[28px] border border-borderSoft bg-card p-5 shadow-soft transition duration-300 hover:-translate-y-0.5">
      <div className="mb-5 flex items-start justify-between gap-4">
        <div>
          <h2 className="text-lg font-semibold tracking-tight">{title}</h2>
          {helper && <p className="mt-1 text-sm leading-6 text-graphiteSoft">{helper}</p>}
        </div>
      </div>
      {children}
    </div>
  );
}

function PageHeading({ title, subtitle, theme, onToggleTheme }) {
  return (
    <div className="rounded-[28px] border border-borderSoft bg-card p-6 shadow-soft">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
        <div>
          <p className="inline-flex rounded-full bg-goldSoft px-3 py-1 text-sm font-semibold text-[#1F1F1F]">PKES Secure</p>
          <h1 className="mt-2 text-3xl font-semibold tracking-tight">{title}</h1>
          <p className="mt-2 max-w-3xl text-sm leading-6 text-graphiteSoft">{subtitle}</p>
        </div>
        {onToggleTheme && <ThemeToggle theme={theme} onToggle={onToggleTheme} />}
      </div>
    </div>
  );
}

function EventTable({ events }) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[1040px] text-left text-sm">
        <thead>
          <tr className="border-b border-borderSoft text-xs text-inkMuted">
            {["Timestamp", "Session ID", "Packet ID", "Attack Type", "Response Time", "RSSI", "Threat Score", "Confidence", "Status"].map((header) => (
              <th key={header} className="px-3 py-3 font-medium">{header}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {events.map((event) => (
            <tr key={`${event.timestamp}-${event.packetId}`} className="border-b border-borderSoft transition hover:bg-linen/70">
              <td className="whitespace-nowrap px-3 py-3 text-graphiteSoft">{event.timestamp}</td>
              <td className="px-3 py-3 font-mono text-graphite">{event.sessionId}</td>
              <td className="px-3 py-3 font-mono text-graphite">{event.packetId}</td>
              <td className="px-3 py-3">{event.attackType}</td>
              <td className="px-3 py-3">{event.responseTime} ms</td>
              <td className="px-3 py-3">{event.rssi} dBm</td>
              <td className="px-3 py-3">{event.threatScore}</td>
              <td className="px-3 py-3">{event.confidence ?? 86}%</td>
              <td className="px-3 py-3"><StatusPill value={event.status} /></td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function ChartCard({ title, children }) {
  return (
    <PremiumCard title={title} helper="Clean telemetry visualization with compact axes and subtle motion.">
      {children}
    </PremiumCard>
  );
}

function LineChartPanel({ data, dataKey, color }) {
  return (
    <ChartBox>
      <ResponsiveContainer width="100%" height="100%">
        <LineChart data={data}>
          <CartesianGrid stroke="var(--color-chart-grid)" vertical={false} />
          <XAxis dataKey="time" tickLine={false} axisLine={false} stroke="var(--color-chart-axis)" tick={{ fontSize: 11 }} />
          <YAxis tickLine={false} axisLine={false} stroke="var(--color-chart-axis)" tick={{ fontSize: 11 }} />
          <Tooltip content={<ChartTooltip />} />
          <Line type="monotone" dataKey={dataKey} stroke={color} strokeWidth={2.5} dot={false} />
        </LineChart>
      </ResponsiveContainer>
    </ChartBox>
  );
}

function AreaChartPanel({ data, dataKey, color }) {
  return (
    <ChartBox>
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={data}>
          <defs>
            <linearGradient id={`${dataKey}Fill`} x1="0" x2="0" y1="0" y2="1">
              <stop offset="0%" stopColor={color} stopOpacity={0.4} />
              <stop offset="100%" stopColor={color} stopOpacity={0.04} />
            </linearGradient>
          </defs>
          <CartesianGrid stroke="var(--color-chart-grid)" vertical={false} />
          <XAxis dataKey="time" tickLine={false} axisLine={false} stroke="var(--color-chart-axis)" tick={{ fontSize: 11 }} />
          <YAxis tickLine={false} axisLine={false} stroke="var(--color-chart-axis)" tick={{ fontSize: 11 }} />
          <Tooltip content={<ChartTooltip />} />
          <Area type="monotone" dataKey={dataKey} stroke={color} fill={`url(#${dataKey}Fill)`} strokeWidth={2} />
        </AreaChart>
      </ResponsiveContainer>
    </ChartBox>
  );
}

function BarChartPanel({ data, dataKey, color }) {
  return (
    <ChartBox>
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data}>
          <CartesianGrid stroke="var(--color-chart-grid)" vertical={false} />
          <XAxis dataKey="time" tickLine={false} axisLine={false} stroke="var(--color-chart-axis)" tick={{ fontSize: 11 }} />
          <YAxis tickLine={false} axisLine={false} stroke="var(--color-chart-axis)" tick={{ fontSize: 11 }} />
          <Tooltip content={<ChartTooltip />} />
          <Bar dataKey={dataKey} fill={color} radius={[10, 10, 0, 0]} />
        </BarChart>
      </ResponsiveContainer>
    </ChartBox>
  );
}

function DonutChart({ data }) {
  return (
    <div className="grid gap-4 md:grid-cols-[1fr_170px]">
      <ChartBox height="h-64">
        <ResponsiveContainer width="100%" height="100%">
          <PieChart>
            <Pie data={data} dataKey="value" nameKey="name" innerRadius={58} outerRadius={90} paddingAngle={4}>
              {data.map((entry) => <Cell key={entry.name} fill={entry.color} />)}
            </Pie>
            <Tooltip content={<ChartTooltip />} />
          </PieChart>
        </ResponsiveContainer>
      </ChartBox>
      <div className="space-y-2 self-center">
        {data.map((entry) => (
          <div key={entry.name} className="flex items-center justify-between rounded-2xl bg-linen px-3 py-2 text-sm">
            <span className="flex items-center gap-2 text-graphiteSoft"><span className="h-2.5 w-2.5 rounded-full" style={{ background: entry.color }} />{entry.name}</span>
            <span className="font-semibold">{entry.value}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

function ResultCard({ label, value, tone }) {
  return (
    <div className="rounded-[24px] border border-borderSoft bg-card p-4 shadow-soft">
      <p className="text-sm text-graphiteSoft">{label}</p>
      <p className={`mt-3 text-xl font-semibold ${textTone(tone)}`}>{value}</p>
    </div>
  );
}

function LargeMetric({ value, label, tone }) {
  return (
    <div className="rounded-[24px] bg-linen p-5">
      <p className={`text-4xl font-semibold tracking-tight ${textTone(tone)}`}>{value}</p>
      <p className="mt-2 text-sm text-graphiteSoft">{label}</p>
    </div>
  );
}

function MiniReadout({ label, value, tone, mono }) {
  return (
    <div className="rounded-2xl border border-borderSoft bg-card px-4 py-3">
      <p className="text-xs text-inkMuted">{label}</p>
      <p className={`mt-1 truncate text-sm font-semibold ${mono ? "font-mono" : ""} ${textTone(tone)}`}>{value}</p>
    </div>
  );
}

function StatusPill({ value }) {
  return <span className={`inline-flex rounded-full px-2.5 py-1 text-xs font-semibold ${pillClass(value)}`}>{value}</span>;
}

function SeverityBadge({ value, dark = false }) {
  return <span className={`inline-flex rounded-full px-2.5 py-1 text-xs font-semibold ${pillClass(value, dark)}`}>{value}</span>;
}

function ThemeToggle({ theme, onToggle }) {
  const Icon = theme === "light" ? Moon : Sun;
  return (
    <button
      type="button"
      onClick={onToggle}
      aria-label="Switch Theme"
      title="Switch Theme"
      className="grid h-11 w-11 shrink-0 place-items-center rounded-full border border-borderSoft bg-card text-graphite shadow-sm transition duration-200 hover:-translate-y-0.5 hover:bg-linen"
      data-theme-toggle={theme}
    >
      <Icon size={19} />
    </button>
  );
}

function IconButton({ label, icon: Icon }) {
  return (
    <button aria-label={label} title={label} className="grid h-10 w-10 place-items-center rounded-full border border-borderSoft bg-card shadow-sm transition hover:-translate-y-0.5">
      <Icon size={18} />
    </button>
  );
}

function ChartBox({ height = "h-60", children }) {
  return <div className={`${height} min-w-0`}>{children}</div>;
}

function ChartTooltip({ active, payload, label }) {
  if (!active || !payload?.length) return null;
  return (
    <div className="rounded-2xl border border-borderSoft bg-card px-3 py-2 text-xs shadow-lift">
      {label && <p className="mb-1 font-medium text-graphite">{label}</p>}
      {payload.map((item) => (
        <p key={item.name} className="text-graphiteSoft">
          <span style={{ color: item.color }}>{item.name}</span>: {item.value}
        </p>
      ))}
    </div>
  );
}

function toneBoxClass(tone) {
  if (tone === "critical") return "border-redAttack bg-[#FEE2E2] text-[#B42318]";
  if (tone === "warning") return "border-amberWarn bg-[#FFF4D6] text-[#B7791F]";
  if (tone === "protected") return "border-[#1D4ED8] bg-[#E8F2FF] text-[#1D4ED8]";
  return "border-greenOk bg-[#E9F6EC] text-[#3A7D44]";
}

function textTone(tone) {
  if (["protected", "Attack Blocked", "Enabled", "ON"].includes(tone)) return "text-[#1D4ED8]";
  if (["critical", "CRITICAL", "BLOCKED"].includes(tone)) return "text-redAttack";
  if (["warning", "WARNING", "FLAGGED"].includes(tone)) return "text-amberWarn";
  if (["success", "INFO", "GRANTED", "Online", "ONLINE"].includes(tone)) return "text-greenOk";
  return "text-graphite";
}

function pillClass(value, dark = false) {
  if (["Attack Blocked", "Malicious Access Granted", "Relay Attack Blocked", "Replay Attack Blocked", "Relay Attack Successful", "Replay Attack Successful"].includes(value)) {
    return value.includes("Blocked") ? "bg-[#E8F2FF] text-[#1D4ED8]" : "bg-[#FEE2E2] text-[#B42318]";
  }
  if (["Normal Activity", "Legitimate Access Granted"].includes(value)) {
    return "bg-[#E9F6EC] text-[#3A7D44]";
  }
  if (value === "Protection ON") {
    return "bg-[#E8F2FF] text-[#1D4ED8]";
  }
  if (value === "Protection OFF") {
    return "bg-[#FEE2E2] text-[#B42318]";
  }
  if (["Low", "Medium", "High"].includes(value)) {
    return value === "Low" ? "bg-[#E9F6EC] text-[#3A7D44]" : value === "Medium" ? "bg-[#FFF4D6] text-[#B7791F]" : "bg-[#FEE2E2] text-[#B42318]";
  }
  if (value === "INFO") {
    return "bg-[#E8F2FF] text-[#1D4ED8]";
  }
  if (value === "WARNING") {
    return "bg-[#FFF4D6] text-[#B7791F]";
  }
  if (value === "CRITICAL") {
    return "bg-[#FEE2E2] text-[#B42318]";
  }
  if (["CRITICAL", "BLOCKED", "Offline", "OFFLINE"].includes(value)) {
    return "bg-[#FEE2E2] text-[#B42318]";
  }
  if (["WARNING", "FLAGGED", "Warning", "Watch", "Armed", "STAGED", "Staged"].includes(value)) {
    return "bg-[#FFF4D6] text-[#B7791F]";
  }
  if (["INFO", "GRANTED", "Online", "ONLINE", "Active", "ACTIVE"].includes(value)) {
    return "bg-[#E9F6EC] text-[#3A7D44]";
  }
  return dark ? "bg-white/10 text-white" : "bg-linen text-graphiteSoft";
}

export default App;
