import React, { useEffect, useRef } from 'react';
import { motion } from 'framer-motion';

interface CinematicSplashProps {
  onComplete: () => void;
}

interface Particle {
  x: number;
  y: number;
  radius: number;
  vx: number;
  vy: number;
  alpha: number;
  pulseSpeed: number;
  pulseAngle: number;
  color: string;
  shadowColor: string;
  shadowBlur: number;
}

export default function CinematicSplash({ onComplete }: CinematicSplashProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  // Background Drifting Glowing Micro-Particles
  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;

    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    let animationFrameId: number;
    let width = (canvas.width = window.innerWidth);
    let height = (canvas.height = window.innerHeight);

    const handleResize = () => {
      if (!canvas) return;
      width = canvas.width = window.innerWidth;
      height = canvas.height = window.innerHeight;
    };
    window.addEventListener('resize', handleResize);

    // Generate 42 subtle particles alternating cold white and electric cyan
    const particleCount = 42;
    const colors = ['#FFFFFF', '#00f2fe', '#06b6d4', '#67e8f9'];
    const particles: Particle[] = [];

    for (let i = 0; i < particleCount; i++) {
      const isCyan = Math.random() > 0.35;
      const chosenColor = isCyan
        ? colors[1 + Math.floor(Math.random() * (colors.length - 1))]
        : colors[0];

      particles.push({
        x: Math.random() * width,
        y: Math.random() * height,
        radius: 1.0 + Math.random() * 1.5, // 1px to 2.5px
        vx: (Math.random() - 0.5) * 0.35, // Slow horizontal drift
        vy: -0.2 - Math.random() * 0.45, // Gentle upward float
        alpha: 0.25 + Math.random() * 0.65,
        pulseSpeed: 0.015 + Math.random() * 0.02,
        pulseAngle: Math.random() * Math.PI * 2,
        color: chosenColor,
        shadowColor: isCyan ? 'rgba(0, 242, 254, 0.85)' : 'rgba(255, 255, 255, 0.7)',
        shadowBlur: 4 + Math.random() * 5, // Subtle glowing shadow
      });
    }

    const render = () => {
      ctx.clearRect(0, 0, width, height);

      for (let i = 0; i < particles.length; i++) {
        const p = particles[i];

        // Update position
        p.x += p.vx;
        p.y += p.vy;
        p.pulseAngle += p.pulseSpeed;

        // Wrap around boundaries
        if (p.y < -15) {
          p.y = height + 15;
          p.x = Math.random() * width;
        }
        if (p.x < -15) p.x = width + 15;
        if (p.x > width + 15) p.x = -15;

        // Subtle alpha breathing
        const currentAlpha = Math.max(0.15, Math.min(0.85, p.alpha + Math.sin(p.pulseAngle) * 0.2));

        // Render particle with glow
        ctx.save();
        ctx.globalAlpha = currentAlpha;
        ctx.shadowBlur = p.shadowBlur;
        ctx.shadowColor = p.shadowColor;
        ctx.fillStyle = p.color;
        ctx.beginPath();
        ctx.arc(p.x, p.y, p.radius, 0, Math.PI * 2);
        ctx.fill();
        ctx.restore();
      }

      animationFrameId = requestAnimationFrame(render);
    };

    render();

    return () => {
      window.removeEventListener('resize', handleResize);
      cancelAnimationFrame(animationFrameId);
    };
  }, []);

  // 6.0s Total Lifetime Lifecycle with Escape Skip
  useEffect(() => {
    const timer = setTimeout(() => {
      onComplete();
    }, 6000);

    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onComplete();
      }
    };

    window.addEventListener('keydown', handleKeyDown);

    return () => {
      clearTimeout(timer);
      window.removeEventListener('keydown', handleKeyDown);
    };
  }, [onComplete]);

  return (
    <motion.div
      initial={{ opacity: 1, scale: 1 }}
      animate={{
        opacity: [1, 1, 0],
        scale: [1, 1, 1.02],
      }}
      transition={{
        times: [0, 5.5 / 6.0, 1], // Stays fully visible until 5.5s, then smoothly fades out by 6.0s
        duration: 6.0,
        ease: 'easeInOut',
      }}
      className="fixed inset-0 z-[100] flex flex-col items-center justify-center bg-[#030712] overflow-hidden select-none"
    >
      {/* Background Micro-Particles Canvas */}
      <canvas
        ref={canvasRef}
        className="absolute inset-0 pointer-events-none opacity-60 z-0"
      />

      {/* Ambient background glows */}
      <div className="absolute w-[650px] h-[650px] rounded-full bg-cyan-500/10 blur-[130px] pointer-events-none z-0" />
      <div className="absolute inset-0 bg-tactical-grid opacity-20 pointer-events-none z-0" />
      <div className="absolute inset-0 scanlines opacity-35 pointer-events-none z-0" />

      {/* Minimalist Skip Button for evaluators */}
      <button
        type="button"
        onClick={onComplete}
        className="absolute top-6 right-8 text-white/30 hover:text-white text-xs font-mono tracking-wider transition-colors duration-200 flex items-center gap-1.5 group cursor-pointer z-50 focus:outline-none"
        aria-label="Skip Introduction"
      >
        <span>SKIP INTRO [ESC / CLICK]</span>
      </button>

      {/* Center Shield Assembly Stage */}
      <div className="relative flex items-center justify-center z-10">
        {/* Shockwave Radial Ring (Triggered at 2.0s upon shield lock) */}
        <motion.div
          initial={{ scale: 0.2, opacity: 0 }}
          animate={{
            scale: [0.2, 0.85, 2.6],
            opacity: [0, 0.95, 0],
            borderWidth: ['4px', '2px', '1px'],
          }}
          transition={{
            delay: 2.0,
            duration: 0.9,
            ease: 'easeOut',
          }}
          className="absolute pointer-events-none w-52 h-52 rounded-full border border-cyan-400 shadow-[0_0_40px_rgba(6,182,212,0.85)]"
        />

        {/* Secondary Shockwave Cyan Flash Flare */}
        <motion.div
          initial={{ opacity: 0, scale: 0.4 }}
          animate={{
            opacity: [0, 0.8, 0],
            scale: [0.4, 1.4, 2.2],
          }}
          transition={{
            delay: 2.0,
            duration: 0.7,
            ease: 'easeOut',
          }}
          className="absolute pointer-events-none w-48 h-48 rounded-full bg-cyan-400/35 blur-2xl"
        />

        {/* Geometric Shield SVG (Assembles 0.0s - 2.0s) */}
        <svg
          viewBox="0 0 200 220"
          className="w-56 h-60 md:w-64 md:h-72 drop-shadow-[0_0_30px_rgba(6,182,212,0.4)] relative z-10"
        >
          <defs>
            <linearGradient id="coreGrad" x1="0%" y1="0%" x2="100%" y2="100%">
              <stop offset="0%" stopColor="#083344" stopOpacity="0.9" />
              <stop offset="50%" stopColor="#062033" stopOpacity="0.95" />
              <stop offset="100%" stopColor="#020d17" stopOpacity="1" />
            </linearGradient>

            <linearGradient id="flankLeftGrad" x1="0%" y1="0%" x2="100%" y2="100%">
              <stop offset="0%" stopColor="#0e3a53" stopOpacity="0.85" />
              <stop offset="100%" stopColor="#03111f" stopOpacity="0.95" />
            </linearGradient>

            <linearGradient id="flankRightGrad" x1="100%" y1="0%" x2="0%" y2="100%">
              <stop offset="0%" stopColor="#0e3a53" stopOpacity="0.85" />
              <stop offset="100%" stopColor="#03111f" stopOpacity="0.95" />
            </linearGradient>

            <linearGradient id="neonCyan" x1="0%" y1="0%" x2="100%" y2="100%">
              <stop offset="0%" stopColor="#67e8f9" />
              <stop offset="100%" stopColor="#06b6d4" />
            </linearGradient>
          </defs>

          {/* Fragment A: Left Flank (0.0s - 2.0s) */}
          <motion.g
            initial={{ opacity: 0, x: -60, y: -30, rotate: -15 }}
            animate={{ opacity: 1, x: 0, y: 0, rotate: 0 }}
            transition={{
              delay: 0.0,
              duration: 2.0,
              ease: [0.16, 1, 0.3, 1],
            }}
            style={{ transformBox: 'fill-box', transformOrigin: 'center' }}
          >
            {/* Shard Outer Shell */}
            <path
              d="M 28 48 L 44 34 L 78 34 L 78 122 L 94 186 L 36 124 Z"
              fill="url(#flankLeftGrad)"
              stroke="url(#neonCyan)"
              strokeWidth="1.8"
              strokeLinejoin="round"
            />
            {/* High-Tech Inset Groove */}
            <path
              d="M 44 56 L 68 56 L 68 116 L 78 148"
              fill="none"
              stroke="#22d3ee"
              strokeWidth="1.2"
              strokeOpacity="0.4"
            />
          </motion.g>

          {/* Fragment B: Right Flank (0.0s - 2.0s) */}
          <motion.g
            initial={{ opacity: 0, x: 60, y: -30, rotate: 15 }}
            animate={{ opacity: 1, x: 0, y: 0, rotate: 0 }}
            transition={{
              delay: 0.0,
              duration: 2.0,
              ease: [0.16, 1, 0.3, 1],
            }}
            style={{ transformBox: 'fill-box', transformOrigin: 'center' }}
          >
            {/* Shard Outer Shell */}
            <path
              d="M 172 48 L 156 34 L 122 34 L 122 122 L 106 186 L 164 124 Z"
              fill="url(#flankRightGrad)"
              stroke="url(#neonCyan)"
              strokeWidth="1.8"
              strokeLinejoin="round"
            />
            {/* High-Tech Inset Groove */}
            <path
              d="M 156 56 L 132 56 L 132 116 L 122 148"
              fill="none"
              stroke="#22d3ee"
              strokeWidth="1.2"
              strokeOpacity="0.4"
            />
          </motion.g>

          {/* Fragment C: Center Chevron / Core (0.0s - 2.0s) */}
          <motion.g
            initial={{ opacity: 0, y: 50, scale: 0.8 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            transition={{
              delay: 0.0,
              duration: 2.0,
              ease: [0.16, 1, 0.3, 1],
            }}
            style={{ transformBox: 'fill-box', transformOrigin: 'center' }}
          >
            {/* Core Shield Spine */}
            <path
              d="M 100 22 L 116 38 L 116 120 L 100 192 L 84 120 L 84 38 Z"
              fill="url(#coreGrad)"
              stroke="url(#neonCyan)"
              strokeWidth="2"
              strokeLinejoin="round"
            />
            {/* Cryptographic Chevron Inset */}
            <path
              d="M 100 48 L 108 58 L 108 112 L 100 156 L 92 112 L 92 58 Z"
              fill="none"
              stroke="#38bdf8"
              strokeWidth="1.2"
              strokeOpacity="0.6"
            />
            {/* Central Node Indicator */}
            <circle cx="100" cy="96" r="3.5" fill="#22d3ee" />
            <circle cx="100" cy="96" r="6" fill="none" stroke="#22d3ee" strokeWidth="1" strokeOpacity="0.5" />
          </motion.g>
        </svg>
      </div>

      {/* Typography & Branding Section */}
      <div className="mt-8 flex flex-col items-center z-10">
        {/* At 2.0s - 3.5s: Title "RAKSHAK" with smooth tracking expansion & neon glow */}
        <motion.h1
          initial={{ opacity: 0, y: 16, letterSpacing: '0.25em' }}
          animate={{ opacity: 1, y: 0, letterSpacing: '0.35em' }}
          transition={{
            delay: 2.0,
            duration: 1.2,
            ease: 'easeOut',
          }}
          className="text-4xl md:text-5xl font-black text-transparent bg-clip-text bg-gradient-to-r from-cyan-400 via-white to-cyan-400 select-none uppercase drop-shadow-[0_0_28px_rgba(6,182,212,0.6)]"
        >
          RAKSHAK
        </motion.h1>

        {/* At 3.0s - 4.0s: Primary Tier Sanskrit Tagline */}
        <motion.p
          initial={{ opacity: 0, y: 8 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{
            delay: 3.0,
            duration: 0.9,
            ease: 'easeOut',
          }}
          className="font-mono text-sm text-cyan-300 tracking-[0.4em] font-bold uppercase drop-shadow-[0_0_10px_rgba(6,182,212,0.5)] select-none text-center mt-3.5"
        >
          SURAKSHA • VIGYAN • NIDHANA
        </motion.p>

        {/* At 3.4s - 4.2s: Secondary Tier Technical Subtitle */}
        <motion.p
          initial={{ opacity: 0, y: 6 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{
            delay: 3.4,
            duration: 0.8,
            ease: 'easeOut',
          }}
          className="font-mono text-[11px] text-cyan-400/70 tracking-[0.25em] uppercase mt-1.5 select-none text-center"
        >
          Sovereign Cryptographic Intelligence & IPsec Forensics
        </motion.p>
      </div>
    </motion.div>
  );
}
