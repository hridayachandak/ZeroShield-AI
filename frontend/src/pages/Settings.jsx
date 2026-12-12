import React, { useState } from 'react';
import { Monitor, SlidersHorizontal, Sparkles } from 'lucide-react';

const SIDEBAR_KEY = 'zeroshield_sidebar_collapsed';
const MOTION_KEY = 'zeroshield_reduce_motion';

export default function Settings() {
  const [compactSidebar, setCompactSidebar] = useState(() => localStorage.getItem(SIDEBAR_KEY) === 'true');
  const [reduceMotion, setReduceMotion] = useState(() => localStorage.getItem(MOTION_KEY) === 'true');

  const updatePreference = (key, value, setter) => {
    localStorage.setItem(key, String(value));
    setter(value);
    window.dispatchEvent(new CustomEvent('zeroshield:preferences', {
      detail: { compactSidebar: key === SIDEBAR_KEY ? value : compactSidebar },
    }));
  };

  return (
    <div className="workspace-page">
      <header className="module-heading">
        <p className="eyebrow"><span className="eyebrow-line" /> WORKSPACE / PREFERENCES</p>
        <h1>Make it<br /><span>yours.</span></h1>
        <p className="module-intro">Tune how ZeroShield AI looks and responds in this browser.</p>
      </header>

      <section className="settings-list">
        <div className="settings-section-title"><SlidersHorizontal size={17} /><span>Interface</span></div>
        <label className="settings-row">
          <span className="settings-icon"><Monitor size={18} /></span>
          <span className="settings-copy">
            <strong>Compact navigation</strong>
            <small>Collapse the sidebar to icons to give your workspace more room.</small>
          </span>
          <input
            type="checkbox"
            checked={compactSidebar}
            onChange={(event) => updatePreference(SIDEBAR_KEY, event.target.checked, setCompactSidebar)}
            aria-label="Compact navigation"
          />
        </label>
        <label className="settings-row">
          <span className="settings-icon"><Sparkles size={18} /></span>
          <span className="settings-copy">
            <strong>Reduce motion</strong>
            <small>Minimize interface animation and transitions.</small>
          </span>
          <input
            type="checkbox"
            checked={reduceMotion}
            onChange={(event) => updatePreference(MOTION_KEY, event.target.checked, setReduceMotion)}
            aria-label="Reduce motion"
          />
        </label>
        <p className="settings-note">Preferences are saved in this browser. Security data and account settings remain managed by your backend.</p>
      </section>
    </div>
  );
}
