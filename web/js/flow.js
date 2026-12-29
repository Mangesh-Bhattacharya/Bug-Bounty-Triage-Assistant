/* Pipeline flow animation, same structure as the PRISM dashboard.
   Each report becomes a particle travelling the rail left to right.
   Likely duplicates visibly drop out at the dedupe gate, so the
   analyst-time saving is something you watch rather than read. */

export const SEV_COLOR = {
  info: '#9c9c9c', low: '#0aac23', medium: '#fbb315',
  high: '#f18a59', critical: '#dc3c3d',
};

const STAGES = [
  { key: 'intake',    label: 'INTAKE' },
  { key: 'normalize', label: 'NORMALIZE' },
  { key: 'dedupe',    label: 'DEDUPE GATE' },
  { key: 'cvss',      label: 'CVSS SCORE' },
  { key: 'lab',       label: 'LAB CHECKLIST' },
  { key: 'ticket',    label: 'TICKET' },
];

export class FlowCanvas {
  constructor(canvas) {
    this.c = canvas;
    this.ctx = canvas.getContext('2d');
    this.particles = [];
    this.pulses = STAGES.map(() => 0);
    this.reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    this.last = performance.now();
    this._resize();
    window.addEventListener('resize', () => this._resize());
    requestAnimationFrame((t) => this._frame(t));
  }

  _resize() {
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const r = this.c.getBoundingClientRect();
    this.w = r.width || 900;
    this.h = r.height || 164;
    this.c.width = Math.round(this.w * dpr);
    this.c.height = Math.round(this.h * dpr);
    this.ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    this.padL = 74;
    this.padR = 74;
    this.railY = Math.round(this.h * 0.47);
  }

  stageX(i) {
    const span = this.w - this.padL - this.padR;
    return this.padL + (span * i) / (STAGES.length - 1);
  }

  /* called for every report the pipeline triages */
  add(item) {
    if (this.particles.length > 220) this.particles.shift();
    const sev = (item.result.cvss31 ? item.result.cvss31.severity : 'info').toLowerCase();
    this.particles.push({
      t: 0,
      speed: this.reduced ? 0.9 : 0.16 + Math.random() * 0.05,
      color: SEV_COLOR[sev] || SEV_COLOR.info,
      r: sev === 'critical' ? 4.2 : sev === 'high' ? 3.6 : 2.9,
      gated: item.result.duplicate.verdict === 'duplicate',
      drop: 0,
      wob: Math.random() * Math.PI * 2,
      dead: false,
    });
  }

  _frame(now) {
    const dt = Math.min((now - this.last) / 1000, 0.05);
    this.last = now;
    this._update(dt);
    this._draw(now);
    requestAnimationFrame((t) => this._frame(t));
  }

  _update(dt) {
    const gateT = 2 / (STAGES.length - 1);      // index 2 -> dedupe gate
    for (const p of this.particles) {
      if (p.dead) continue;
      p.t += p.speed * dt;
      if (p.gated && p.t >= gateT) {
        p.drop += dt * 2.2;
        if (p.drop > 1) p.dead = true;
      } else if (p.t >= 1.04) {
        p.dead = true;
      }
      const stage = Math.min(STAGES.length - 1, Math.floor(p.t * (STAGES.length - 1) + 0.5));
      if (stage >= 0 && !p.gated) this.pulses[stage] = 1;
    }
    this.particles = this.particles.filter((p) => !p.dead);
    this.pulses = this.pulses.map((v) => Math.max(0, v - dt * 2.4));
  }

  _draw(now) {
    const { ctx, w, h } = this;
    ctx.clearRect(0, 0, w, h);
    // rail
    ctx.strokeStyle = 'rgba(255,255,255,0.14)';
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(this.stageX(0), this.railY);
    ctx.lineTo(this.stageX(STAGES.length - 1), this.railY);
    ctx.stroke();
    // stages
    ctx.font = '10px ui-monospace, monospace';
    ctx.textAlign = 'center';
    STAGES.forEach((s, i) => {
      const x = this.stageX(i);
      const pulse = this.pulses[i];
      ctx.beginPath();
      ctx.arc(x, this.railY, 5 + pulse * 4, 0, Math.PI * 2);
      ctx.fillStyle = pulse > 0.05 ? '#00a888' : '#1f1f1f';
      ctx.fill();
      ctx.strokeStyle = 'rgba(255,255,255,0.28)';
      ctx.stroke();
      ctx.fillStyle = '#9c9c9c';
      ctx.fillText(s.label, x, this.railY + 30);
    });
    // particles
    for (const p of this.particles) {
      const x = this.stageX(0) + (this.stageX(STAGES.length - 1) - this.stageX(0)) * Math.min(p.t, 1);
      const y = this.railY + Math.sin(now / 420 + p.wob) * 3 + p.drop * 46;
      ctx.globalAlpha = 1 - p.drop;
      ctx.beginPath();
      ctx.arc(x, y, p.r, 0, Math.PI * 2);
      ctx.fillStyle = p.color;
      ctx.fill();
      ctx.globalAlpha = 1;
    }
  }
}
