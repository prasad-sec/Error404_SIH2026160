import React, { useEffect, useRef } from 'react';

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

export default function AmbientParticles() {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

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

    // 45 to 60 slow-drifting micro-particles (52 count)
    const particleCount = 52;
    const cyanTones = ['#06b6d4', '#22d3ee', '#00f2fe', '#67e8f9'];
    const particles: Particle[] = [];

    for (let i = 0; i < particleCount; i++) {
      const isCyan = Math.random() > 0.35;
      const color = isCyan
        ? cyanTones[Math.floor(Math.random() * cyanTones.length)]
        : '#ffffff';

      particles.push({
        x: Math.random() * width,
        y: Math.random() * height,
        radius: 1.0 + Math.random() * 1.4, // 1px to 2.4px micro-particles
        vx: (Math.random() - 0.5) * 0.25, // Gentle drifting movement
        vy: -0.18 - Math.random() * 0.38, // Slow upward drift
        alpha: 0.25 + Math.random() * 0.6,
        pulseSpeed: 0.012 + Math.random() * 0.018,
        pulseAngle: Math.random() * Math.PI * 2,
        color,
        shadowColor: isCyan ? 'rgba(6, 182, 212, 0.85)' : 'rgba(255, 255, 255, 0.7)',
        shadowBlur: 4 + Math.random() * 5,
      });
    }

    const render = () => {
      ctx.clearRect(0, 0, width, height);

      for (let i = 0; i < particles.length; i++) {
        const p = particles[i];

        // Update positions with floating oscillation
        p.x += p.vx + Math.sin(p.pulseAngle) * 0.08;
        p.y += p.vy;
        p.pulseAngle += p.pulseSpeed;

        // Wrap around boundaries
        if (p.y < -10) {
          p.y = height + 10;
          p.x = Math.random() * width;
        }
        if (p.x < -10) p.x = width + 10;
        if (p.x > width + 10) p.x = -10;

        // Subtle alpha breathing
        const currentAlpha = Math.max(0.18, Math.min(0.85, p.alpha + Math.sin(p.pulseAngle) * 0.18));

        // Render glowing particle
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

  return (
    <canvas
      ref={canvasRef}
      className="fixed inset-0 pointer-events-none z-0 opacity-70"
    />
  );
}
