const motion = window.matchMedia('(prefers-reduced-motion: reduce)');
if (!motion.matches && 'IntersectionObserver' in window) {
  const observer = new IntersectionObserver(entries => {
    for (const entry of entries) {
      if (entry.isIntersecting) {
        entry.target.classList.add('visible');
        observer.unobserve(entry.target);
      }
    }
  });
  document.querySelectorAll('.reveal').forEach(el => observer.observe(el));
  document.documentElement.classList.add('motion');
}

const toggle = document.getElementById('motion');
let paused = motion.matches;
let frame;
const canvas = document.getElementById('lattice-canvas');
const ctx = canvas.getContext('2d');
let W, H, points = [], mouse = { x: -1000, y: -1000 };

function resize() {
  W = canvas.width = canvas.offsetWidth;
  H = canvas.height = canvas.offsetHeight;
  points = [];
  const spacing = 84;
  for (let x = 0; x < W + spacing; x += spacing) {
    for (let y = 0; y < H + spacing; y += spacing) {
      points.push({ ox: x + (Math.random() - 0.5) * 18, oy: y + (Math.random() - 0.5) * 18, x, y });
    }
  }
}

function draw() {
  ctx.clearRect(0, 0, W, H);
  for (const p of points) {
    const dx = mouse.x - p.ox, dy = mouse.y - p.oy;
    const dist = Math.sqrt(dx * dx + dy * dy);
    const inf = Math.max(0, 1 - dist / 250);
    p.x += (p.ox + dx * inf * 0.14 - p.x) * 0.08;
    p.y += (p.oy + dy * inf * 0.14 - p.y) * 0.08;
  }
  ctx.lineWidth = 0.5;
  for (let i = 0; i < points.length; i++) {
    for (let j = i + 1; j < points.length; j++) {
      const dx = points[i].x - points[j].x, dy = points[i].y - points[j].y;
      const dist = Math.sqrt(dx * dx + dy * dy);
      if (dist < 115) {
        ctx.strokeStyle = `rgba(0,240,255,${(1 - dist / 115) * 0.12})`;
        ctx.beginPath();
        ctx.moveTo(points[i].x, points[i].y);
        ctx.lineTo(points[j].x, points[j].y);
        ctx.stroke();
      }
    }
  }
  for (const p of points) {
    const dx = mouse.x - p.x, dy = mouse.y - p.y;
    const glow = Math.max(0, 1 - Math.sqrt(dx * dx + dy * dy) / 200);
    ctx.beginPath();
    ctx.arc(p.x, p.y, 1.2 + glow * 2, 0, Math.PI * 2);
    ctx.fillStyle = `rgba(0,240,255,${0.15 + glow * 0.5})`;
    ctx.fill();
  }
  if (!paused) frame = requestAnimationFrame(draw);
}
document.addEventListener('mousemove', e => { mouse.x = e.clientX; mouse.y = e.clientY; });
function renderMotion() {
  cancelAnimationFrame(frame);
  toggle.textContent = paused ? 'Play animation' : 'Pause animation';
  resize();
  draw();
}
if (ctx) {
  toggle.hidden = false;
  toggle.addEventListener('click', () => { paused = !paused; renderMotion(); });
  motion.addEventListener('change', () => { paused = motion.matches; renderMotion(); });
  window.addEventListener('resize', renderMotion);
  renderMotion();
}
