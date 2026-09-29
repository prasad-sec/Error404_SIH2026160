import React, { useEffect, useRef } from 'react';

const ParticleNetwork = () => {
  const canvasRef = useRef(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;
    
    let animationFrameId;
    let particles = [];
    
    const initCanvas = () => {
      canvas.width = window.innerWidth || 1920;
      canvas.height = window.innerHeight || 1080;
      
      // Sparse, tiny particle count for high-performance void background
      const particleCount = Math.floor((canvas.width * canvas.height) / 14000);
      
      particles = [];
      for (let i = 0; i < Math.max(35, particleCount); i++) {
        particles.push({
          x: Math.random() * canvas.width,
          y: Math.random() * canvas.height,
          radius: Math.random() * 1.2 + 0.4, // Tiny dot
          vx: (Math.random() - 0.5) * 0.15, // Extremely slow drifting movement
          vy: (Math.random() - 0.5) * 0.15,
          color: Math.random() > 0.75 ? 'rgba(34, 211, 238, 0.45)' : 'rgba(255, 255, 255, 0.18)' // Faint cyan or white
        });
      }
    };

    const drawParticles = () => {
      if (!canvas || !ctx) return;
      ctx.clearRect(0, 0, canvas.width, canvas.height);
      
      // Update & Draw
      for (let i = 0; i < particles.length; i++) {
        const p = particles[i];
        
        p.x += p.vx;
        p.y += p.vy;
        
        // Wrap around edges smoothly
        if (p.x < 0) p.x = canvas.width;
        if (p.x > canvas.width) p.x = 0;
        if (p.y < 0) p.y = canvas.height;
        if (p.y > canvas.height) p.y = 0;
        
        ctx.beginPath();
        ctx.arc(p.x, p.y, p.radius, 0, Math.PI * 2);
        ctx.fillStyle = p.color;
        
        // Subtle glow effect for slightly larger dots
        if (p.radius > 1.0) {
          ctx.shadowBlur = 4;
          ctx.shadowColor = p.color;
        } else {
          ctx.shadowBlur = 0;
        }
        
        ctx.fill();
        ctx.closePath();
      }
      
      // Draw Connections (Sparse neural net / constellation effect)
      for (let i = 0; i < particles.length; i++) {
        for (let j = i + 1; j < particles.length; j++) {
          const dx = particles[i].x - particles[j].x;
          const dy = particles[i].y - particles[j].y;
          const distance = Math.sqrt(dx * dx + dy * dy);
          
          if (distance < 90) {
            ctx.beginPath();
            ctx.moveTo(particles[i].x, particles[i].y);
            ctx.lineTo(particles[j].x, particles[j].y);
            
            // Fading line based on distance
            const opacity = (1 - distance / 90) * 0.08;
            ctx.strokeStyle = `rgba(34, 211, 238, ${opacity})`;
            ctx.lineWidth = 0.5;
            ctx.stroke();
          }
        }
      }
      
      animationFrameId = window.requestAnimationFrame(drawParticles);
    };

    initCanvas();
    drawParticles();

    const handleResize = () => {
      initCanvas();
    };

    window.addEventListener('resize', handleResize);
    
    return () => {
      window.removeEventListener('resize', handleResize);
      if (animationFrameId) {
        window.cancelAnimationFrame(animationFrameId);
      }
    };
  }, []);

  return (
    <canvas
      ref={canvasRef}
      className="fixed inset-0 pointer-events-none z-0 bg-black"
    />
  );
};

export default ParticleNetwork;
