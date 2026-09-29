import React, { useState, useEffect } from 'react';
import Shell from './components/Shell';
import CinematicSplash from './components/CinematicSplash';
import AmbientParticles from './components/AmbientParticles';

const SPLASH_VERSION = 'rakshak_splash_seen_v2';

export default function App() {
  const [showSplash, setShowSplash] = useState(true);

  useEffect(() => {
    try {
      localStorage.removeItem('rakshak_splash_seen');
      localStorage.removeItem('rakshak_splash_seen_v1');
    } catch {
      // ignore
    }
  }, []);

  return (
    <div className="relative min-h-screen w-full bg-black text-slate-200 overflow-x-hidden selection:bg-cyan-500/20 selection:text-cyan-200 font-sans">
      <AmbientParticles />
      {showSplash ? (
        <CinematicSplash key={SPLASH_VERSION} onComplete={() => setShowSplash(false)} />
      ) : (
        <Shell />
      )}
    </div>
  );
}
