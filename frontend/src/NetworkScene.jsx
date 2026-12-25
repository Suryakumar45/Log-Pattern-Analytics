import { useEffect, useRef, useState } from 'react'
import {
  Shield,
  UserRound,
  Globe,
  Database,
  Monitor,
  RotateCcw,
  Orbit,
  Pause,
  X,
  Skull,
  Network,
  Focus,
} from 'lucide-react'

// Docker service addresses. Storage is a volume, not another network endpoint.
const nodes = [
  [
    'Attack Simulator',
    '172.28.0.40',
    '#ef3566',
    Skull,
    'Optional Docker tool. The simulator route represents a traffic source. Report IPs may be external to this lab.',
  ],
  [
    'Normal User',
    '172.28.0.50',
    '#00af94',
    UserRound,
    'Optional Docker client for routine web requests.',
  ],
  [
    'Demo Website',
    '172.28.0.10',
    '#2279f6',
    Globe,
    'Nginx writes access.log to the shared demo-logs volume.',
  ],
  [
    'Log Analyzer',
    '172.28.0.20',
    '#7643ed',
    Shield,
    'FastAPI reads the shared volume and serves reports over HTTP and WebSocket.',
  ],
  [
    'Dashboard',
    '172.28.0.30',
    '#069fd7',
    Monitor,
    'React receives reports from FastAPI through the frontend proxy.',
  ],
  [
    'SQLite',
    'Local volume',
    '#d78918',
    Database,
    'Local SQLite history on analyzer-data. Supabase is an optional integration. This route illustrates persistence, not a network service.',
  ],
]
const edges = [
  [0, 2, 'Attack'],
  [1, 2, 'Normal'],
  [2, 3, 'Logs'],
  [3, 4, 'API'],
  [3, 5, 'Storage'],
]
const wide = [
  [0.132, 0.205],
  [0.132, 0.69],
  [0.372, 0.413],
  [0.628, 0.413],
  [0.868, 0.205],
  [0.868, 0.69],
]
const narrow = [
  [0.255, 0.125],
  [0.745, 0.125],
  [0.255, 0.448],
  [0.745, 0.448],
  [0.745, 0.777],
  [0.255, 0.777],
]
const clamp = (x, a, b) => Math.max(a, Math.min(b, x))
const ease = (t) => 1 - Math.pow(1 - clamp(t, 0, 1), 3)
const greenCores = ['#19cc60', '#08ba98', '#10b779', '#14d681', '#32c773', '#0bb9a1']
const greenRoutes = ['#a1ff65', '#1aeac6', '#4dff9b', '#16f17c', '#3bdebd']
const originalRoutes = ['#ff426b', '#02b692', '#447ffe', '#8555f6', '#dc9326']
const icons = [
  'M12 2L21 6V13L18 16V20H6V16L3 13V6ZM7 10L10 11M17 10L14 11M10 20V17M14 20V17',
  'M16 7A4 4 0 1 1 8 7A4 4 0 1 1 16 7M4 21V19Q4 14 12 14T20 19V21',
  'M22 12A10 10 0 1 1 2 12A10 10 0 1 1 22 12M2 12H22M12 2Q4 12 12 22Q20 12 12 2',
  'M12 2L21 5V11Q21 18 12 22Q3 18 3 11V5ZM8 12L11 15L16 9',
  'M3 4H21V17H3ZM12 17V21M7 21H17M6 12L9 9L12 12L17 7',
  'M3 6A9 3.5 0 1 0 21 6A9 3.5 0 1 0 3 6V18A9 3.5 0 0 0 21 18V6M3 12A9 3.5 0 0 0 21 12',
]

function texture(T, draw) {
  const canvas = document.createElement('canvas')
  canvas.width = canvas.height = 128
  const ctx = canvas.getContext('2d')
  draw(ctx)
  const map = new T.CanvasTexture(canvas)
  map.colorSpace = T.SRGBColorSpace
  return map
}

// A rim-lit glass shell and a shaded inner sphere avoid screen-space refraction passes.
function mount(T, stage, refs, settings, counters, highlight) {
  const dark = settings.current.dark
  const colors = dark ? greenRoutes : originalRoutes
  const renderer = new T.WebGLRenderer({
    alpha: true,
    antialias: true,
    powerPreference: 'high-performance',
  })
  const canvas = renderer.domElement
  stage.prepend(canvas)
  const world = new T.Scene(),
    camera = new T.OrthographicCamera(-1, 1, 1, -1, 1, 6000)
  world.fog = new T.Fog(dark ? 0x03150f : 0xe6efff, 1870, 2920)
  const vec = (...v) => new T.Vector3(...v)
  const add = (p, o) => {
    p.add(o)
    return o
  }
  const mesh = (p, g, m) => add(p, new T.Mesh(g, m))
  const flat = (color, opacity = 1) =>
    new T.MeshBasicMaterial({ color, transparent: true, opacity, depthWrite: false })
  const glow = texture(T, (c) => {
    const g = c.createRadialGradient(64, 64, 0, 64, 64, 64)
    g.addColorStop(0, '#fff')
    g.addColorStop(0.34, '#ffffff88')
    g.addColorStop(1, '#ffffff00')
    c.fillStyle = g
    c.fillRect(0, 0, 128, 128)
  })
  const sprite = (p, map, color, size, opacity) => {
    const o = add(
      p,
      new T.Sprite(new T.SpriteMaterial({ map, color, opacity, transparent: true, depthWrite: false })),
    )
    o.scale.setScalar(size)
    return o
  }
  add(world, new T.HemisphereLight(0xffffff, dark ? 0x076d44 : 0xb7baff, dark ? 1.36 : 1.65))
  const sun = add(world, new T.DirectionalLight(0xfffaff, 2.65))
  sun.position.set(-3, 6, 4)
  const ball = new T.SphereGeometry(1, 32, 22),
    dot = new T.SphereGeometry(1, 10, 7)
  const ring = (p, r, w, col, alpha) => {
    const o = mesh(p, new T.TorusGeometry(r, w, 5, 56), flat(col, alpha))
    o.rotation.x = Math.PI / 2
    return o
  }
  const shell = new T.ShaderMaterial({
    transparent: true,
    depthWrite: false,
    vertexShader: `varying vec3 n;void main(){n=normalMatrix*normal;gl_Position=projectionMatrix*modelViewMatrix*vec4(position,1.);}`,
    fragmentShader: `varying vec3 n;void main(){vec3 v=normalize(n);float f=pow(1.-abs(v.z),2.3);float s=pow(max(dot(v,normalize(vec3(-.38,.69,.64))),0.),55.);float b=pow(max(dot(v,normalize(vec3(.2,-.81,.55))),0.),14.);gl_FragColor=vec4(.96,.99,1.,.045+.88*f+.94*s+.46*b);}`,
  })
  const bodies = nodes.map(([, , original], i) => {
    const color = dark ? greenCores[i] : original
    const p = add(world, new T.Group())
    const base = mesh(
      p,
      new T.PlaneGeometry(5, 5),
      new T.MeshBasicMaterial({ map: glow, transparent: true, color, opacity: 0.51, depthWrite: false }),
    )
    base.rotation.x = -Math.PI / 2
    base.position.y = -1.17
    const reflection = mesh(p, new T.CircleGeometry(0.93, 40), flat(color, 0.13))
    reflection.rotation.x = -Math.PI / 2
    reflection.position.y = -1.15
    for (const r of [1.05, 1.28, 1.67])
      ring(p, r, 0.015, color, r > 1.3 ? 0.24 : 0.62).position.y = -1.12
    sprite(p, glow, color, dark ? 5.0 : 4.1, dark ? 0.52 : 0.57)
    const core = mesh(
      p,
      ball,
      new T.MeshPhongMaterial({
        color,
        specular: dark ? 0x305448 : 0x243452,
        shininess: 60,
        emissive: color,
        emissiveIntensity: dark ? 0.24 : 0.14,
      }),
    )
    core.scale.setScalar(0.89)
    mesh(p, ball, shell)
    const orbit = ring(p, 1.235, 0.019, color, 0.85)
    const moon = mesh(orbit, dot, new T.MeshBasicMaterial({ color }))
    moon.scale.setScalar(0.085)
    moon.position.x = 1.235
    const logo = sprite(
      p,
      texture(T, (c) => {
        c.scale(128 / 24, 128 / 24)
        c.strokeStyle = '#fff'
        c.lineJoin = c.lineCap = 'round'
        c.lineWidth = 1.85
        c.stroke(new Path2D(icons[i]))
      }),
      0xffffff,
      1.05,
      1,
    )
    logo.renderOrder = 5
    return { p, logo, orbit, anchor: vec() }
  })
  const shock = ring(world, 1, 0.028, 0xff2255, 0.8)
  const floor = new T.GridHelper(3600, 90, dark ? 0x20d58d : 0x99aede, dark ? 0x20d58d : 0x99aede)
  floor.material.transparent = true
  floor.material.opacity = dark ? 0.175 : 0.23
  floor.material.depthWrite = false
  floor.rotation.y = 0.55
  world.add(floor)
  const routes = edges.map(([a, b], i) => {
    const group = add(world, new T.Group())
    const particles = []
    for (let j = 0; j < 3; j++) {
      const head = mesh(group, dot, new T.MeshBasicMaterial({ color: dark ? 0xd6ffdf : colors[i] }))
      const halo = sprite(head, glow, colors[i], dark ? 7 : 5, dark ? 0.95 : 0.76)
      halo.renderOrder = 2
      const trail = mesh(group, new T.ConeGeometry(1, 1, 8), flat(colors[i], 0.76))
      particles.push({ head, trail })
    }
    return { group, particles, a, b }
  })
  let w,
    h,
    small,
    radius,
    points,
    frameId,
    visible = true,
    last = 0,
    age = settings.current.intro ? 0 : 3,
    clock = 0,
    drift = 0,
    angle = 0,
    yaw = 0,
    tilt = 0,
    parallax = 0,
    target = vec(),
    zoom = 1,
    drag = null,
    blockClick = false,
    stamp = 0,
    burst = 9
  const up = vec(0, 1, 0),
    tmp = vec(),
    tip = vec(),
    aim = vec()
  const born = performance.now() + (settings.current.intro ? 550 : 0)
  const pitch = 0.62
  function resize() {
    w = stage.clientWidth
    h = stage.clientHeight
    if (!w || !h) return
    small = w < 570
    points = small ? narrow : wide
    radius = small ? clamp(w * 0.059, 16, 23) : clamp(w * 0.033, 19, 28)
    renderer.setPixelRatio(Math.min(devicePixelRatio, small ? 1.4 : 1.65))
    renderer.setSize(w, h, false)
    Object.assign(camera, { left: -w / 2, right: w / 2, top: h / 2, bottom: -h / 2 })
    floor.position.y = -radius * 1.19
    bodies.forEach(({ anchor }, i) =>
      anchor.set((points[i][0] - 0.5) * w, 0, ((points[i][1] - 0.5) * h) / Math.sin(pitch)),
    )
    routes.forEach((route, i) => {
      const a = bodies[route.a].anchor,
        b = bodies[route.b].anchor
      const mid = a.clone().lerp(b, 0.5)
      mid.y = small ? (i === 2 ? 56 : 25) : [46, 34, 72, 43, 33][i]
      if (small && i !== 2) mid.x += i === 0 ? -64 : i === 1 ? 64 : i === 3 ? 64 : 0
      if (small && i === 4) {
        mid.x += 12
        mid.z += 80
      }
      route.curve = new T.QuadraticBezierCurve3(a, mid, b)
      if (!route.line) route.line = mesh(route.group, new T.BufferGeometry(), flat(colors[i], 0.85))
      route.line.geometry.dispose()
      route.line.geometry = new T.TubeGeometry(route.curve, 56, small ? 0.98 : 1.3, 6, false)
    })
    wake()
  }
  function wake() {
    if (!frameId && visible && !document.hidden) frameId = requestAnimationFrame(draw)
  }
  function draw(now) {
    frameId = 0
    if (!visible || document.hidden || !w || !h) return
    const s = settings.current,
      dt = Math.min(0.05, (now - last) / 1000),
      smooth = s.motion ? 1 - Math.exp(-dt * 6) : 1
    last = now
    age = s.motion && !s.skip ? Math.max(age, (now - born) / 1000) : 4
    if (!s.pause && s.motion) {
      clock += dt * s.speed
      if (!s.still && !drag && s.focus == null) drift += dt
    }
    if (stamp !== s.signal) {
      stamp = s.signal
      burst = stamp && Date.now() - s.signalTime < 2000 ? 0 : 9
    }
    if (!s.pause) burst += dt
    const selected = s.focus != null
    const limit = small ? 0.06 : Math.min(0.145, w / 6000)
    const wanted = clamp(
      angle + (s.motion && !selected ? Math.sin(drift * 0.32) * 0.058 + parallax * 0.023 : 0),
      -limit,
      limit,
    )
    yaw += (wanted - yaw) * smooth
    aim.set(0, 0, 0)
    if (selected) aim.copy(bodies[s.focus].anchor).multiplyScalar(small ? 0.105 : 0.11)
    target.lerp(aim, smooth)
    zoom += ((selected ? 1.115 : 1) - zoom) * smooth
    camera.zoom = zoom * (0.74 + 0.26 * ease(age / 1.05))
    camera.updateProjectionMatrix()
    const el = pitch + tilt + (s.motion && !selected ? Math.sin(drift * 0.27) * 0.012 : 0)
    const az = yaw + 0.23 * (1 - ease(age / 0.86))
    camera.position
      .set(Math.sin(az) * Math.cos(el), Math.sin(el), Math.cos(az) * Math.cos(el))
      .multiplyScalar(1800)
      .add(target)
    camera.lookAt(target)
    camera.updateMatrixWorld()
    bodies.forEach(({ p, orbit, logo, anchor }, i) => {
      const k = ease((age - 0.035 * i) / 0.7)
      p.position.copy(anchor).multiplyScalar(0.57 + 0.43 * k)
      p.position.y = (1 - k) * 110
      p.scale.setScalar(radius * k * (i === s.focus ? 1.17 : i === s.hover ? 1.08 : 1))
      orbit.rotation.set(
        1.2 + 0.26 * Math.sin(clock * 0.76 + i),
        i * 0.68 + 0.3 * Math.sin(clock * 0.44),
        clock * 0.65,
      )
      logo.position.copy(camera.position).sub(target).normalize().multiplyScalar(1.01)
      const v = tmp.copy(p.position).project(camera)
      const x = clamp(((v.x + 1) * w) / 2, small ? 62 : 66, w - (small ? 62 : 66))
      const y = clamp(((1 - v.y) * h) / 2, radius + 14, h - radius - 57)
      // Non-intersecting label lanes also protect both edges during focus.
      const [u, t] = points[i]
      const safeX = clamp(
        x,
        u * w - (small ? 10 : Math.min(18, (w * 0.24 - 122) / 2)),
        u * w + (small ? 10 : Math.min(18, (w * 0.24 - 122) / 2)),
      )
      const btn = refs.current[i]
      if (btn) {
        btn.style.transform = `translate3d(${safeX}px,${clamp(y, t * h - 16, t * h + 16)}px,0)`
        btn.style.opacity = clamp((k - 0.87) * 9, 0, 1)
      }
    })
    routes.forEach(({ a, b, line, curve, particles, group }, i) => {
      const lit = s.hover != null ? s.hover === a || s.hover === b : s.edge == null || i === s.edge
      const active = s.counts[i] > 0
      group.visible = age > 0.48
      line.material.opacity = lit
        ? active
          ? s.hover == null && s.edge == null
            ? 0.75
            : 1
          : 0.28
        : 0.15
      line.geometry.setDrawRange(0, 36 * Math.floor(56 * ease((age - 0.48) / 0.64)))
      let count = 0
      particles.forEach(({ head, trail }, j) => {
        head.visible = trail.visible = !!(active && lit && j < s.counts[i] && age > 0.96)
        if (!head.visible) return
        const progress = (0.29 + clock * (i === 0 ? s.rate : 0.215 + i * 0.024) + j / s.counts[i]) % 1
        curve.getPointAt(progress, head.position)
        if (
          head.position.distanceTo(bodies[a].anchor) < radius * 0.9 ||
          head.position.distanceTo(bodies[b].anchor) < radius * 0.9
        ) {
          head.visible = trail.visible = false
          return
        }
        count++
        head.scale.setScalar((small ? 2.75 : 3.5) * (s.hover == null ? 1 : 1.2))
        curve.getPointAt(Math.max(0, progress - 0.108), tip)
        trail.position.copy(tip).lerp(head.position, 0.5)
        trail.scale.set(2.1, tip.distanceTo(head.position), 2.1)
        trail.quaternion.setFromUnitVectors(up, tmp.copy(tip).sub(head.position).normalize())
      })
      const counter = counters.current[i]
      if (counter && counter.textContent !== String(count)) counter.textContent = String(count)
    })
    shock.visible = burst < 1.45 && s.motion
    if (shock.visible) {
      shock.position.copy(bodies[2].anchor)
      shock.scale.setScalar(radius * (1 + 2.35 * (burst % 0.725)))
      shock.material.opacity = 1 - (burst % 0.725) / 0.725
    }
    renderer.render(world, camera)

    if (
      s.motion &&
      (!s.pause ||
        age < 1.2 ||
        Math.abs(yaw - wanted) > 0.0002 ||
        Math.abs(zoom - (selected ? 1.115 : 1)) > 0.0003 ||
        target.distanceTo(aim) > 0.05)
    )
      wake()
  }
  // Test only five short projected curves on pointer movement, never raycast the full scene.
  function findRoute(e) {
    const rect = stage.getBoundingClientRect()
    let distance = 12,
      hit = null
    if (e.target === canvas)
      routes.forEach(({ curve }, index) => {
        for (let k = 1; k < 26; k++) {
          const v = curve.getPoint(k / 26, tmp).project(camera)
          const d = Math.hypot(
            ((v.x + 1) * w) / 2 + rect.left - e.clientX,
            ((1 - v.y) * h) / 2 + rect.top - e.clientY,
          )
          if (d < distance) {
            distance = d
            hit = index
          }
        }
      })
    highlight(hit)
  }
  const events = {
    pointerdown: (e) => {
      if (e.button !== 0) return
      drag = [e.clientX, e.clientY, angle, tilt]
      blockClick = false
    },
    pointermove: (e) => {
      if (!drag) findRoute(e)
      if (drag) {
        const dx = e.clientX - drag[0],
          dy = e.clientY - drag[1]
        if (Math.abs(dx) + Math.abs(dy) > 5) {
          blockClick = true
          angle = clamp(drag[2] + dx * 0.002, -0.145, 0.145)
          tilt = clamp(drag[3] + dy * 0.0005, -0.035, 0.035)
        }
      } else if (!settings.current.still)
        parallax = (e.clientX - stage.getBoundingClientRect().left) / w - 0.5
      wake()
    },
    pointerup: () => {
      drag = null
    },
    pointerleave: () => {
      drag = null
      parallax = 0
      highlight(null)
    },
    pointercancel: () => {
      drag = null
    },
    click: (e) => {
      if (blockClick && e.detail) {
        e.stopPropagation()
        blockClick = false
      }
    },
  }
  for (const [key, fn] of Object.entries(events)) stage.addEventListener(key, fn, true)
  const resizeWatch = new ResizeObserver(resize)
  resizeWatch.observe(stage)
  const visibilityWatch = new IntersectionObserver(([entry]) => {
    visible = entry.isIntersecting
    if (visible) wake()
  })
  visibilityWatch.observe(stage)
  document.addEventListener('visibilitychange', wake)
  resize()
  return {
    wake,
    reset() {
      angle = tilt = parallax = drift = 0
      highlight(null)
      wake()
    },
    dispose() {
      cancelAnimationFrame(frameId)
      resizeWatch.disconnect()
      visibilityWatch.disconnect()
      document.removeEventListener('visibilitychange', wake)
      for (const [key, fn] of Object.entries(events)) stage.removeEventListener(key, fn, true)
      const resources = new Set()
      world.traverse((o) => {
        if (o.geometry) resources.add(o.geometry)
        if (o.material) {
          resources.add(o.material)
          if (o.material.map) resources.add(o.material.map)
        }
      })
      resources.forEach((r) => r.dispose())
      renderer.dispose()
      canvas.remove()
    },
  }
}

export default function NetworkScene({
  dark,
  motion,
  pause,
  speed,
  signal,
  focus,
  setFocus,
  scenario,
  skip,
  intro,
  health,
  traffic,
  children,
}) {
  const colors = dark ? greenRoutes : originalRoutes
  const [edge, setEdge] = useState(null),
    counters = useRef([])
  const stage = useRef(),
    refs = useRef([]),
    api = useRef(),
    settings = useRef({})
  const [hover, setHover] = useState(null),
    [still, setStill] = useState(false),
    [ready, setReady] = useState('loading'),
    [burst, setBurst] = useState(false)
  const rank = { Critical: 3, High: 2, Medium: 1, Low: 1 }[signal?.severity] || 1
  const route = scenario ? (scenario.severity ? 0 : 1) : null
  const counts = traffic
    ? [route === 1 || !signal ? 0 : rank, route === 0 ? 0 : 2, 2, 2, 1]
    : [0, 0, 0, 0, 0]
  settings.current = {
    dark,
    motion,
    pause,
    speed,
    signal: signal?.id || 0,
    signalTime: signal?.time,
    focus,
    edge,
    hover,
    still,
    rate: 0.26 + 0.115 * rank,
    counts,
    route,
    intro,
    skip,
  }
  useEffect(() => {
    let active = true
    import('three')
      .then((T) => {
        if (!active) return
        api.current = mount(T, stage.current, refs, settings, counters, setEdge)
        setReady('ok')
      })
      .catch(() => {
        if (active) setReady('fallback')
      })
    return () => {
      active = false
      api.current?.dispose()
      api.current = null
    }
  }, [dark])
  useEffect(() => {
    api.current?.wake()
  })
  useEffect(() => {
    if (!signal?.id || Date.now() - signal.time > 2100) {
      setBurst(false)
      return
    }
    setBurst(true)
    const t = setTimeout(() => setBurst(false), 2100)
    return () => clearTimeout(t)
  }, [signal?.id])
  function reset() {
    setFocus(null)
    api.current?.reset()
  }
  return (
    <section className="panel network">
      <div className="panelTitle">
        <h2>
          <Network />
          Lab network
        </h2>
        <span className="tag">{ready === 'fallback' ? '2D' : 'Docker lab'}</span>
        <div className="actions right">
          <button
            className="square"
            aria-label={still ? 'Resume rotation' : 'Pause rotation'}
            title={still ? 'Resume rotation' : 'Pause rotation'}
            aria-pressed={still}
            onClick={() => setStill(!still)}
            disabled={!motion || ready !== 'ok'}
          >
            {still ? <Orbit /> : <Pause />}
          </button>
          <button className="square" aria-label="Reset view" title="Reset view" onClick={reset}>
            <RotateCcw />
          </button>
        </div>
      </div>
      <div
        className={`stage ${ready}`}
        ref={stage}
        onKeyDown={(e) => {
          if (e.key === 'Escape') reset()
        }}
      >
        {ready !== 'ok' &&
          [wide, narrow].map((pts, n) => (
            <svg
              key={n}
              className={'backup view' + n}
              viewBox="0 0 100 100"
              preserveAspectRatio="none"
              aria-hidden="true"
            >
              {edges.map(([a, b], i) => (
                <path
                  key={i}
                  d={`M${pts[a][0] * 100} ${pts[a][1] * 100} Q${(pts[a][0] + pts[b][0]) * 50} ${(pts[a][1] + pts[b][1]) * 50 - 9} ${pts[b][0] * 100} ${pts[b][1] * 100}`}
                  stroke={colors[i]}
                  fill="none"
                  strokeWidth="2"
                  vectorEffect="non-scaling-stroke"
                />
              ))}
            </svg>
          ))}
        {nodes.map(([name, ip, color, Icon, detail], i) => (
          <button
            key={name}
            style={{
              '--node': dark ? greenCores[i] : color,
              '--wx': wide[i][0] * 100 + '%',
              '--wy': wide[i][1] * 100 + '%',
              '--sx': narrow[i][0] * 100 + '%',
              '--sy': narrow[i][1] * 100 + '%',
            }}
            ref={(el) => (refs.current[i] = el)}
            className="node"
            aria-pressed={focus === i}
            onPointerEnter={(e) => {
              if (e.pointerType !== 'touch') setHover(i)
            }}
            onPointerLeave={() => setHover(null)}
            onFocus={(e) => {
              if (e.currentTarget.matches(':focus-visible')) setHover(i)
            }}
            onBlur={() => setHover(null)}
            onClick={() => {
              api.current?.reset()
              setFocus(i)
            }}
          >
            <span className="orb">
              <Icon />
            </span>
            <span className="label">
              <strong>{name}</strong>
              <code>{ip}</code>
            </span>
            {i === 2 && burst ? (
              <span className="detected" role="status">
                {scenario ? 'Demo · ' : ''}Detected
              </span>
            ) : (
              hover === i && (
                <span className="tooltip">
                  {['Traffic source', 'Web client', 'Nginx', 'FastAPI', 'React', 'SQLite volume'][i]}
                </span>
              )
            )}
          </button>
        ))}
      </div>
      <div className="legend">
        <span>{ready === 'fallback' ? 'Routes' : 'Visual packets'}</span>
        {edges.map(([a, b, label], i) => (
          <span key={a + label} className={edge === i ? 'highlight' : ''}>
            <i style={{ background: colors[i] }} />
            {label} {ready !== 'fallback' && <b ref={(el) => (counters.current[i] = el)} />}
          </span>
        ))}
      </div>
      {focus != null && (
        <div className="detail">
          <Focus />
          <div>
            <b>
              {nodes[focus][0]} · {nodes[focus][1]}
            </b>
            <p>
              {nodes[focus][4]}{' '}
              {focus === 5 && health?.supabase_configured
                ? 'Supabase URL configured. Sync is unverified.'
                : ''}
            </p>
          </div>
          <button className="square right" onClick={reset} aria-label="Close details">
            <X />
          </button>
        </div>
      )}
      {children}
    </section>
  )
}
