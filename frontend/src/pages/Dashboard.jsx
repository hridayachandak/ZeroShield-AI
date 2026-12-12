import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity,
  ArrowDownRight,
  ArrowRight,
  ArrowUpRight,
  AlertTriangle,
  CircleCheck,
  Search,
  Server,
  Shield,
  Wifi,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api } from '../services/api';

const chartTooltip = {
  contentStyle: {
    background: '#101510',
    border: '1px solid rgba(255,255,255,.12)',
    borderRadius: '12px',
    color: '#f5f7f4',
    fontSize: '12px',
  },
  labelStyle: { color: '#a4ada3', marginBottom: 4 },
  itemStyle: { color: '#b7ff82' },
};

function MetricCard({ label, value, note, icon: Icon, tone = 'green', trend }) {
  return (
    <article className={`metric-card metric-${tone}`}>
      <div className="metric-topline">
        <span>{label}</span>
        {React.createElement(Icon, { size: 17, strokeWidth: 1.6 })}
      </div>
      <div className="metric-value">{value}</div>
      <div className="metric-note">
        {trend && <span className="metric-trend"><ArrowDownRight size={13} /> {trend}</span>}
        <span>{note}</span>
      </div>
    </article>
  );
}

function ChartPanel({ title, subtitle, children, className = '' }) {
  return (
    <section className={`dashboard-panel ${className}`}>
      <div className="panel-heading">
        <div>
          <h2>{title}</h2>
          <p>{subtitle}</p>
        </div>
        <span className="panel-menu-dot" aria-hidden="true">···</span>
      </div>
      {children}
    </section>
  );
}

export default function Dashboard() {
  const [stats, setStats] = useState(null);
  const [threats, setThreats] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [search, setSearch] = useState('');
  const [chartsReady, setChartsReady] = useState(false);

  useEffect(() => {
    if (loading) return undefined;
    const frame = window.requestAnimationFrame(() => setChartsReady(true));
    return () => window.cancelAnimationFrame(frame);
  }, [loading]);

  const fetchData = useCallback(async () => {
    setLoading(true);
    setChartsReady(false);
    setError('');
    try {
      const [statsData, threatsData] = await Promise.all([
        api.get('/stats'),
        api.get('/threats'),
      ]);
      setStats(statsData);
      setThreats(Array.isArray(threatsData) ? threatsData : Array.isArray(threatsData?.items) ? threatsData.items : []);
    } catch (err) {
      console.error('Failed to load dashboard data:', err);
      setError(err.message || 'Dashboard data could not be loaded.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchData();
  }, [fetchData]);

  const riskScore = stats?.risk_score ?? 0;
  const activeAlerts = stats?.active_alerts ?? 0;
  const monitoredEndpoints = stats?.monitored_endpoints ?? 0;
  const trafficData = Array.isArray(stats?.traffic_data) ? stats.traffic_data : [];
  const apiActivityData = Array.isArray(stats?.api_activity) ? stats.api_activity : [];
  const riskTrendData = Array.isArray(stats?.risk_trend) ? stats.risk_trend : [];
  const status = stats?.system_status || 'Unknown';

  const filteredThreats = useMemo(() => {
    const query = search.trim().toLowerCase();
    if (!query) return threats;
    return threats.filter((threat) =>
      [threat.name, threat.title, threat.desc, threat.explanation, threat.ip, threat.status]
        .some((value) => String(value || '').toLowerCase().includes(query)),
    );
  }, [search, threats]);

  return (
    <div className="workspace-page dashboard-page">
      <section className="dashboard-hero">
        <div className="hero-glow" aria-hidden="true" />
        <div className="hero-contours" aria-hidden="true" />
        <div className="hero-side-note">
          <span className="live-indicator" />
          <span>LIVE DEFENSE</span>
          <span className="hero-side-rule" />
          <span>THREAT INTELLIGENCE<br />IN REAL TIME</span>
        </div>
        <div className="hero-content">
          <p className="eyebrow"><span className="eyebrow-line" /> SECURITY OPERATIONS / OVERVIEW</p>
          <h1>Security.<br /><span>In motion.</span></h1>
          <div className="hero-bottom">
            <p>AI-powered protection for your infrastructure.<br className="hidden sm:block" /> See what’s happening across your environment.</p>
            <Link to="/app/threats" className="hero-link">
              Explore detections <ArrowRight size={15} />
            </Link>
          </div>
        </div>
        <div className="hero-status-card">
          <div className="hero-status-icon"><Shield size={17} /></div>
          <div>
            <span>Protection status</span>
            <strong><i /> {status}</strong>
          </div>
          <span className="hero-status-arrow"><ArrowUpRight size={15} /></span>
        </div>
        <div className="hero-index">01 <span>/</span> 09</div>
      </section>

      {error && (
        <div className="data-error" role="alert">
          <AlertTriangle size={17} />
          <span>{error}</span>
          <button type="button" onClick={fetchData}>Retry</button>
        </div>
      )}

      <section className="metrics-grid" aria-label="Security metrics">
        <MetricCard
          label="Risk score"
          value={loading && !stats ? '—' : riskScore}
          note="Current environment risk"
          icon={Activity}
          tone="lime"
          trend="Live"
        />
        <MetricCard
          label="Active threats"
          value={loading && !stats ? '—' : activeAlerts}
          note="Detections requiring attention"
          icon={AlertTriangle}
          tone="coral"
        />
        <MetricCard
          label="Monitored endpoints"
          value={loading && !stats ? '—' : Number(monitoredEndpoints).toLocaleString()}
          note="Infrastructure under watch"
          icon={Server}
          tone="mint"
        />
        <MetricCard
          label="System status"
          value={status}
          note="Backend health status"
          icon={Wifi}
          tone="neutral"
        />
      </section>

      <section className="charts-grid" aria-label="Security activity charts">
        <ChartPanel title="Traffic patterns" subtitle="Requests and anomalies · last 24 hours">
          <div className="chart-key">
            <span><i className="key-green" /> Traffic</span>
            <span><i className="key-white" /> Anomalies</span>
          </div>
          <div className="chart-container">
            {trafficData.length && chartsReady ? (
              <ResponsiveContainer width="100%" height="100%" minWidth={0} minHeight={180} initialDimension={{ width: 640, height: 226 }}>
                <AreaChart data={trafficData} margin={{ top: 8, right: 4, left: -20, bottom: 0 }}>
                  <defs>
                    <linearGradient id="trafficFill" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="#b7ff82" stopOpacity={0.28} />
                      <stop offset="100%" stopColor="#b7ff82" stopOpacity={0} />
                    </linearGradient>
                    <linearGradient id="anomalyFill" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="#e9f4e3" stopOpacity={0.12} />
                      <stop offset="100%" stopColor="#e9f4e3" stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid stroke="rgba(255,255,255,.07)" vertical={false} />
                  <XAxis dataKey="time" tickLine={false} axisLine={false} tick={{ fill: '#7c887c', fontSize: 10 }} />
                  <YAxis tickLine={false} axisLine={false} tick={{ fill: '#7c887c', fontSize: 10 }} />
                  <Tooltip {...chartTooltip} />
                  <Area type="monotone" dataKey="value" name="Traffic" stroke="#b7ff82" strokeWidth={2} fill="url(#trafficFill)" />
                  <Area type="monotone" dataKey="anomalies" name="Anomalies" stroke="#eff4eb" strokeOpacity={0.65} strokeWidth={1.5} fill="url(#anomalyFill)" />
                </AreaChart>
              </ResponsiveContainer>
            ) : <div className="chart-empty">{loading || (trafficData.length && !chartsReady) ? 'Loading traffic data…' : 'No traffic data available.'}</div>}
          </div>
        </ChartPanel>

        <ChartPanel title="API activity" subtitle="Requests, errors, and blocked traffic · 7 days">
          <div className="chart-key">
            <span><i className="key-green" /> Requests</span>
            <span><i className="key-coral" /> Errors</span>
            <span><i className="key-muted" /> Blocked</span>
          </div>
          <div className="chart-container">
            {apiActivityData.length && chartsReady ? (
              <ResponsiveContainer width="100%" height="100%" minWidth={0} minHeight={180} initialDimension={{ width: 640, height: 226 }}>
                <BarChart data={apiActivityData} margin={{ top: 8, right: 0, left: -20, bottom: 0 }} barGap={3}>
                  <CartesianGrid stroke="rgba(255,255,255,.07)" vertical={false} />
                  <XAxis dataKey="day" tickLine={false} axisLine={false} tick={{ fill: '#7c887c', fontSize: 10 }} />
                  <YAxis tickLine={false} axisLine={false} tick={{ fill: '#7c887c', fontSize: 10 }} />
                  <Tooltip {...chartTooltip} cursor={{ fill: 'rgba(255,255,255,.04)' }} />
                  <Bar dataKey="requests" name="Requests" fill="#b7ff82" radius={[4, 4, 0, 0]} />
                  <Bar dataKey="errors" name="Errors" fill="#ff8d72" radius={[4, 4, 0, 0]} />
                  <Bar dataKey="blocked" name="Blocked" fill="#8b9688" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            ) : <div className="chart-empty">{loading || (apiActivityData.length && !chartsReady) ? 'Loading activity data…' : 'No activity data available.'}</div>}
          </div>
        </ChartPanel>
      </section>

      <section className="lower-grid">
        <ChartPanel title="Risk trend" subtitle="Environment risk score · 30 days" className="risk-panel">
          <div className="chart-key"><span><i className="key-green" /> Risk score</span></div>
          <div className="chart-container chart-container-short">
            {riskTrendData.length && chartsReady ? (
              <ResponsiveContainer width="100%" height="100%" minWidth={0} minHeight={160} initialDimension={{ width: 640, height: 180 }}>
                <LineChart data={riskTrendData} margin={{ top: 8, right: 8, left: -20, bottom: 0 }}>
                  <CartesianGrid stroke="rgba(255,255,255,.07)" vertical={false} />
                  <XAxis dataKey="day" tickLine={false} axisLine={false} tick={{ fill: '#7c887c', fontSize: 10 }} />
                  <YAxis domain={[0, 100]} tickLine={false} axisLine={false} tick={{ fill: '#7c887c', fontSize: 10 }} />
                  <Tooltip {...chartTooltip} />
                  <Line type="monotone" dataKey="score" name="Risk" stroke="#b7ff82" strokeWidth={2} dot={false} activeDot={{ r: 4, fill: '#b7ff82', stroke: '#111' }} />
                </LineChart>
              </ResponsiveContainer>
            ) : <div className="chart-empty">{loading || (riskTrendData.length && !chartsReady) ? 'Loading risk trend…' : 'No risk trend available.'}</div>}
          </div>
        </ChartPanel>

        <section className="dashboard-panel threats-panel">
          <div className="panel-heading">
            <div>
              <h2>Threat activity</h2>
              <p>Recent signals across your environment</p>
            </div>
            <Link to="/app/threats" className="panel-arrow" aria-label="Open threat detection"><ArrowRight size={16} /></Link>
          </div>
          <label className="threat-search">
            <Search size={15} />
            <input
              type="search"
              placeholder="Search threats or IPs"
              value={search}
              onChange={(event) => setSearch(event.target.value)}
              aria-label="Search threats or IP addresses"
            />
          </label>
          <div className="threat-list">
            {filteredThreats.slice(0, 5).map((threat, index) => {
              const isActive = threat.status === 'Active';
              const isInvestigating = threat.status === 'Investigating';
              return (
                <article className="threat-row" key={`${threat.name || threat.title}-${index}`}>
                  <span className={`threat-marker ${isActive ? 'marker-alert' : isInvestigating ? 'marker-watch' : 'marker-safe'}`}>
                    {isActive ? <AlertTriangle size={15} /> : <CircleCheck size={15} />}
                  </span>
                  <div className="threat-copy">
                    <strong>{threat.name || threat.title || 'Security event'}</strong>
                    <span>{threat.desc || threat.explanation || threat.ip || 'Detection event'}</span>
                  </div>
                  <span className={`threat-status ${isActive ? 'status-alert' : isInvestigating ? 'status-watch' : 'status-safe'}`}>
                    {threat.status || 'Detected'}
                  </span>
                </article>
              );
            })}
            {!filteredThreats.length && (
              <div className="threat-empty">{search ? 'No threats match your search.' : loading ? 'Loading threat activity…' : 'No active threats detected.'}</div>
            )}
          </div>
          <Link to="/app/threats" className="view-all-link">View all detections <ArrowRight size={14} /></Link>
        </section>
      </section>
    </div>
  );
}
