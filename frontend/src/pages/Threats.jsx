import React, { useState, useEffect, useCallback } from 'react';
import { Brain, AlertTriangle, Clock, Info } from 'lucide-react';
import { useNotifications } from '../context/NotificationContext';
import { api } from '../services/api';
import { connectAuthenticatedSocket } from '../services/socket';
import ModuleHeading from '../components/ModuleHeading';

export default function Threats() {
  const [threats, setThreats] = useState([]);
  const [analyzing, setAnalyzing] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [selectedThreat, setSelectedThreat] = useState(null);
  const [analystNotes, setAnalystNotes] = useState('');
  const { addNotification } = useNotifications();

  const fetchDetections = useCallback(async () => {
    setError('');
    try {
      const data = await api.get('/detections');
      setThreats(Array.isArray(data) ? data : (Array.isArray(data.items) ? data.items : []));
    } catch (err) {
      setError(err.message || 'Threat detections could not be loaded.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchDetections();
  }, [fetchDetections]);

  useEffect(() => {
    const socket = connectAuthenticatedSocket();
    socket.on('threat:detected', () => fetchDetections());
    socket.on('threat:updated', () => fetchDetections());
    socket.on('analysis:completed', () => fetchDetections());
    return () => socket.disconnect();
  }, [fetchDetections]);

  const handleRunAnalysis = async () => {
    setAnalyzing(true);
    try {
      const result = await api.post('/analyze');
      addNotification({
          title: 'AI Analysis Complete',
          message: `${result.threatsCreated ?? 0} new threat record(s) created.`,
          severity: 'info',
          type: 'system'
      });
      fetchDetections(); // Refresh list after analysis
    } catch (err) {
      addNotification({
          title: 'Analysis Failed',
          message: err.message || 'Failed to connect to the analysis engine.',
          severity: 'warning',
          type: 'system'
      });
    } finally {
      setAnalyzing(false);
    }
  };

  return (
    <div className="workspace-page">
      <ModuleHeading
        eyebrow="DETECT / AI ANALYSIS"
        title="AI threat"
        emphasis="detection."
        description="Behavioral analysis powered by machine learning."
        action={(
          <button
            type="button"
            onClick={handleRunAnalysis}
            disabled={analyzing}
            className="module-primary-action"
          >
            <Brain className={analyzing ? 'animate-pulse' : ''} size={16} />
            {analyzing ? 'Analyzing…' : 'Run AI analysis'}
          </button>
        )}
      />

      {error && (
        <div className="data-error" role="alert">
          <AlertTriangle size={17} />
          <span>{error}</span>
          <button type="button" onClick={fetchDetections}>Retry</button>
        </div>
      )}
      {loading ? (
        <div className="flex items-center justify-center p-10">
          <div className="w-8 h-8 rounded-full border-t-2 border-[#00f0ff] animate-spin"></div>
        </div>
      ) : (
        <div className="flex flex-col gap-4">
          {threats.length === 0 ? (
            <div className="text-slate-500 py-6 text-center">
              {error ? 'Threat detections are unavailable.' : 'No structural threats detected on the active nodes.'}
            </div>
          ) : (
            threats.map((threat) => {
              const normalizedSeverity = String(threat.severity || 'Low').toLowerCase();
              const isCritical = normalizedSeverity === 'critical';
              const isHigh = normalizedSeverity === 'high';
              const threatId = threat._id || threat.id;
              const deviceName = threat.device?.hostName || 'Unknown device';
              const status = threat.status || 'New';
              const timestamp = threat.detectedAt || threat.timestamp;
              
              return (
                <div key={threatId} onClick={() => {
                  setSelectedThreat(selectedThreat === threatId ? null : threatId);
                  setAnalystNotes(threat.investigation?.analystNotes || '');
                }} className={`flex items-start gap-4 p-5 rounded-xl border cursor-pointer ${
                  isCritical || isHigh
                    ? 'bg-[#1a0f14] border-rose-900/50'
                    : 'bg-[#14120b] border-amber-900/50'
                }`}>
                  
                  {/* Icon Container */}
                  <div className={`mt-1 flex items-center justify-center w-10 h-10 rounded-lg shrink-0 ${
                    isCritical ? 'bg-rose-500/10' : 'bg-transparent'
                  }`}>
                    {isCritical 
                      ? <AlertTriangle className="w-5 h-5 text-rose-500" />
                      : <Clock className="w-5 h-5 text-amber-500" />
                    }
                  </div>

                  {/* Content */}
                  <div className="flex-1 flex flex-col gap-3">
                    
                    {/* Meta Row */}
                    <div className="flex items-center gap-3 text-xs font-medium text-slate-400">
                      <div className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase tracking-wider ${
                        isCritical || isHigh ? 'bg-rose-500/20 text-rose-500' : 'bg-amber-500/20 text-amber-500'
                      }`}>
                        {status}
                      </div>
                      <span>{timestamp ? new Date(timestamp).toLocaleString() : 'Time unavailable'}</span>
                      <span>·</span>
                      <span>Risk: {threat.riskScore ?? 0}/100</span>
                      <span>·</span>
                      <span>{deviceName}</span>
                      <span>·</span>
                      <span>{threat.sourceKind || 'LIVE'}</span>
                    </div>

                    {/* Title */}
                    <h3 className="text-base text-slate-200 font-medium">{threat.title}</h3>
                    <div className="text-xs text-slate-500 uppercase tracking-wider">
                      {threat.category || 'UNCLASSIFIED'} · Evidence quality: {threat.evidenceQuality || 'low'}
                    </div>

                    {/* Explanation Box */}
                    <div className={`flex items-start gap-2 p-3 rounded-lg text-sm ${
                      isCritical ? 'bg-rose-950/20 text-slate-400' : 'bg-[#1a1814] text-slate-400'
                    }`}>
                      <Info className="w-4 h-4 mt-0.5 shrink-0 opacity-50" />
                      <p>{threat.explanation || 'No supporting explanation is available.'}</p>
                    </div>
                    {selectedThreat === threatId && (
                      <div className="p-3 rounded-lg border border-slate-800 text-sm text-slate-400" onClick={(event) => event.stopPropagation()}>
                        <div className="mb-2">
                          <strong className="text-slate-300">Detection evidence</strong>
                        </div>
                        {(threat.evidence || []).length === 0 ? (
                          <p>No structured evidence was stored.</p>
                        ) : (
                          <ul className="list-disc pl-5">
                            {(threat.evidence || []).map((item, index) => (
                              <li key={`${item.eventId || 'event'}-${index}`}>{item.description}</li>
                            ))}
                          </ul>
                        )}
                        {(threat.recommendations || []).length > 0 && (
                          <div className="mt-3">
                            <strong className="text-slate-300">Recommended investigation</strong>
                            <ul className="list-disc pl-5 mt-1">
                              {threat.recommendations.map((item, index) => <li key={index}>{item}</li>)}
                            </ul>
                          </div>
                        )}
                        <label className="block mt-3">
                          <span className="block mb-1">Analyst notes</span>
                          <textarea
                            value={analystNotes}
                            onChange={(event) => setAnalystNotes(event.target.value)}
                            maxLength={5000}
                            rows={3}
                            className="w-full bg-[#0b1019] border border-slate-700 rounded px-2 py-1"
                          />
                        </label>
                        <label className="block mt-3">
                          <span className="mr-2">Investigation status</span>
                          <select
                            value={status}
                            className="bg-[#0b1019] border border-slate-700 rounded px-2 py-1"
                            onChange={async (event) => {
                              try {
                                await api.put(`/threats/${threatId}/status`, {
                                  status: event.target.value,
                                  analystNotes
                                });
                                fetchDetections();
                              } catch (updateError) {
                                setError(updateError.message || 'Investigation status could not be updated.');
                              }
                            }}
                          >
                            <option>New</option>
                            <option>Under Investigation</option>
                            <option>Resolved</option>
                            <option>False Positive</option>
                          </select>
                        </label>
                      </div>
                    )}

                  </div>
                </div>
              );
            })
          )}
        </div>
      )}

    </div>
  );
}
