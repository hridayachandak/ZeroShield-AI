import { useEffect, useMemo, useState } from 'react';
import { Info } from 'lucide-react';
import { api } from '../services/api';
import {
  startSimulation,
  stopSimulation,
  subscribe,
} from '../services/simulationService';
import type { SimulationEvent, SimulationScenario } from '../services/simulationService';
import ScenarioCard from '../components/simulation/ScenarioCard';
import RunPanel from '../components/simulation/RunPanel';
import ModuleHeading from '../components/ModuleHeading';

const scenarios: Array<{
  id: SimulationScenario;
  title: string;
  description: string;
  icon: 'zap' | 'target' | 'lock';
}> = [
  {
    id: 'injection',
    title: 'API Injection Attack',
    description: 'Simulates SQL/NoSQL injection via API endpoints',
    icon: 'zap',
  },
  {
    id: 'ddos',
    title: 'DDoS Traffic Spike',
    description: 'Simulates volumetric DDoS attack on load balancer',
    icon: 'target',
  },
  {
    id: 'bruteforce',
    title: 'Brute Force Login Attack',
    description: 'Simulates repeated failed logins and credential stuffing against the login route',
    icon: 'lock',
  },
];

export default function AttackSimulation() {
  const [events, setEvents] = useState<SimulationEvent[]>([]);
  const [activeScenario, setActiveScenario] = useState<SimulationScenario | null>(null);
  const [now, setNow] = useState(() => Date.now());
  const [logSyncError, setLogSyncError] = useState('');

  useEffect(() => subscribe((event) => {
    setEvents((current) => [...current, event]);
    api.post('/logs/simulation-events', event).catch((error: unknown) => {
      setLogSyncError(error instanceof Error ? error.message : 'Simulation event could not be saved to Security Logs.');
    });
  }), []);

  const scenarioName = scenarios.find((scenario) => scenario.id === activeScenario)?.title ?? '';
  const startEvent = events.find((event) => event.action === 'scenario_started');
  const hasEnded = events.some((event) => event.type === 'attack_ended');
  const isRunning = Boolean(startEvent) && !hasEnded;

  useEffect(() => {
    if (!isRunning) return undefined;

    const timer = window.setInterval(() => setNow(Date.now()), 250);
    return () => window.clearInterval(timer);
  }, [isRunning]);

  const elapsedMs = useMemo(() => {
    if (!startEvent) return 0;
    const endEvent = events.find((event) => event.type === 'attack_ended');
    return Math.max(0, (endEvent?.ts ?? now) - startEvent.ts);
  }, [events, now, startEvent]);

  const runScenario = (scenario: SimulationScenario) => {
    setEvents([]);
    setLogSyncError('');
    setActiveScenario(scenario);
    setNow(Date.now());
    startSimulation(scenario);
  };

  return (
    <div className="workspace-page">
      <ModuleHeading
        eyebrow="PROTECT / CONTROLLED TESTING"
        title="Attack simulation"
        emphasis="engine."
        description="Run controlled simulations to discover vulnerabilities."
      />

      <div className="flex items-start gap-2 rounded-lg border border-[#00f0ff]/15 bg-[#00f0ff]/[0.04] px-4 py-3 mb-8 text-xs sm:text-sm text-slate-400">
        <Info className="w-4 h-4 text-[#00f0ff] shrink-0 mt-0.5" />
        <span>Simulations only target localhost and are tagged as simulated. They never appear in real threat stats.</span>
      </div>
      {logSyncError && (
        <div className="data-error mb-6" role="status">
          <Info className="w-4 h-4" />
          <span>Simulation continues locally, but its event was not saved to Security Logs: {logSyncError}</span>
        </div>
      )}

      <div className="grid grid-cols-1 md:grid-cols-3 gap-6 mb-8">
        {scenarios.map((scenario) => (
          <ScenarioCard
            key={scenario.id}
            {...scenario}
            active={activeScenario === scenario.id}
            disabled={isRunning}
            running={isRunning && activeScenario === scenario.id}
            onRun={() => runScenario(scenario.id)}
          />
        ))}
      </div>

      {activeScenario && (
        <RunPanel
          events={events}
          scenarioName={scenarioName}
          elapsedMs={elapsedMs}
          running={isRunning}
          onStop={stopSimulation}
        />
      )}
    </div>
  );
}
