import { useEffect, useRef } from "react";
import * as THREE from "three";
import { OrbitControls } from "three/examples/jsm/controls/OrbitControls.js";

function colorForStatus(kind, status) {
  if (kind === "gateway") return 0x2563eb;
  if (status === "BLOCK") return 0xe11d48;
  if (status === "REVIEW" || status === "TAINTED" || status === "CONFIDENTIAL") return 0xd97706;
  if (status === "ALLOW" || status === "PUBLIC") return 0x18181b;
  return 0x71717a;
}

function makeLabelSprite(text, status) {
  const canvas = document.createElement("canvas");
  const ctx = canvas.getContext("2d");
  canvas.width = 512;
  canvas.height = 128;

  const clean = String(text || "").replace(/\n/g, " · ");
  const display = clean.length > 34 ? `${clean.slice(0, 32)}…` : clean;

  ctx.clearRect(0, 0, canvas.width, canvas.height);
  ctx.font = "600 32px 'Plus Jakarta Sans', system-ui, sans-serif";
  const textWidth = Math.min(480, ctx.measureText(display).width + 44);
  const boxX = (canvas.width - textWidth) / 2;
  const boxY = 28;
  const boxH = 62;

  ctx.fillStyle = "rgba(255, 255, 255, 0.94)";
  ctx.strokeStyle =
    status === "BLOCK"
      ? "rgba(225, 29, 72, 0.55)"
      : status === "Active" || status === "ALLOW"
      ? "rgba(37, 99, 235, 0.55)"
      : "rgba(15, 23, 42, 0.16)";
  ctx.lineWidth = 2;

  ctx.beginPath();
  ctx.roundRect(boxX, boxY, textWidth, boxH, 12);
  ctx.fill();
  ctx.stroke();

  ctx.fillStyle =
    status === "BLOCK"
      ? "#E11D48"
      : status === "Active"
      ? "#059669"
      : "#18181B";
  ctx.textAlign = "center";
  ctx.textBaseline = "middle";
  ctx.fillText(display, canvas.width / 2, boxY + boxH / 2);

  const texture = new THREE.CanvasTexture(canvas);
  texture.needsUpdate = true;
  const material = new THREE.SpriteMaterial({
    map: texture,
    transparent: true,
    depthWrite: false,
  });
  const sprite = new THREE.Sprite(material);
  sprite.scale.set(4.1, 1.02, 1);
  return sprite;
}

export default function ThreeNetwork({ graph, onSelectNode, heightClass = "h-[430px]" }) {
  const containerRef = useRef(null);
  const onSelectRef = useRef(onSelectNode);
  onSelectRef.current = onSelectNode;

  useEffect(() => {
    const container = containerRef.current;
    if (!container) return undefined;

    const width = container.clientWidth || 720;
    const height = container.clientHeight || 430;
    const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

    let renderer;
    try {
      renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true });
    } catch {
      return undefined;
    }

    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 1.5));
    renderer.setSize(width, height);
    container.innerHTML = "";
    container.appendChild(renderer.domElement);

    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(45, width / height, 0.1, 250);
    camera.position.set(0, 4.2, 18.5);

    const controls = new OrbitControls(camera, renderer.domElement);
    controls.enableDamping = true;
    controls.dampingFactor = 0.06;
    controls.minDistance = 8;
    controls.maxDistance = 34;

    // 3D Starfield inside the WebGL scene for true spatial depth
    const starCount = 260;
    const starPos = new Float32Array(starCount * 3);
    for (let i = 0; i < starCount; i += 1) {
      starPos[i * 3] = (Math.random() - 0.5) * 46;
      starPos[i * 3 + 1] = (Math.random() - 0.5) * 28;
      starPos[i * 3 + 2] = -6 - Math.random() * 24;
    }
    const starGeo = new THREE.BufferGeometry();
    starGeo.setAttribute("position", new THREE.BufferAttribute(starPos, 3));
    const starMat = new THREE.PointsMaterial({
      color: 0x71717a,
      size: 0.08,
      transparent: true,
      opacity: 0.35,
    });
    scene.add(new THREE.Points(starGeo, starMat));

    // Lighting
    scene.add(new THREE.AmbientLight(0xffffff, 0.95));
    const keyLight = new THREE.DirectionalLight(0xffffff, 1.15);
    keyLight.position.set(8, 12, 10);
    scene.add(keyLight);
    const tealFill = new THREE.PointLight(0x2563eb, 1.2, 30);
    tealFill.position.set(0, 2, 4);
    scene.add(tealFill);

    // Central AgentShield Gateway
    const gatewayGroup = new THREE.Group();
    const outerGeo = new THREE.OctahedronGeometry(1.15, 0);
    const outerWire = new THREE.LineSegments(
      new THREE.EdgesGeometry(outerGeo),
      new THREE.LineBasicMaterial({ color: 0x18181b, transparent: true, opacity: 0.85 })
    );
    const innerGeo = new THREE.OctahedronGeometry(0.62, 0);
    const innerMat = new THREE.MeshStandardMaterial({
      color: 0x2563eb,
      emissive: 0x059669,
      emissiveIntensity: 0.3,
      metalness: 0.2,
      roughness: 0.3,
      transparent: true,
      opacity: 0.9,
    });
    const innerCore = new THREE.Mesh(innerGeo, innerMat);
    gatewayGroup.add(outerWire, innerCore);
    gatewayGroup.userData = {
      raw: {
        id: "gateway:3d",
        kind: "gateway",
        label: "AgentShield Gateway\n14-layer security core",
        status: "Active",
        metadata: {
          mode: "3D WebGL Topology",
          layers: 14,
          enforcement: "Fail-closed BLOCK > REVIEW > ALLOW",
        },
      },
    };
    scene.add(gatewayGroup);

    const gwLabel = makeLabelSprite("AgentShield Gateway", "Active");
    gwLabel.position.set(0, 1.65, 0);
    scene.add(gwLabel);

    // Build spacious 3D layout
    const rawNodes = graph?.nodes || [];
    const rawEdges = graph?.edges || [];
    const toolCalls = rawNodes.filter((n) => n.kind === "tool_call").slice(-8);
    const visibleIds = new Set(toolCalls.map((n) => n.id));
    for (const e of rawEdges) {
      if (visibleIds.has(e.source) || visibleIds.has(e.target)) {
        visibleIds.add(e.source);
        visibleIds.add(e.target);
      }
    }

    const activeNodes = rawNodes.length
      ? rawNodes.filter((n) => visibleIds.has(n.id))
      : [
          {
            id: "topo:agent",
            kind: "agent",
            label: "AI Agent (email-agent-01)",
            status: "Ready",
            metadata: { role: "Caller" },
          },
          {
            id: "topo:tools",
            kind: "tool_call",
            label: "Protected Tools",
            status: "ALLOW",
            metadata: { tools: ["read_email", "read_file", "send_email"] },
          },
        ];

    const laneX = {
      source: -9.2,
      asset: -8.6,
      taint: -5.4,
      agent: -3.2,
      tool_call: 4.8,
      destination: 9.0,
    };
    const laneCounts = {};
    const nodePositions = new Map([["gateway:core", new THREE.Vector3(0, 0, 0)]]);
    const clickableMeshes = [innerCore];

    for (const n of activeNodes) {
      const lane = n.kind in laneX ? n.kind : "tool_call";
      const idx = laneCounts[lane] || 0;
      laneCounts[lane] = idx + 1;

      const row = idx % 4;
      const colDepth = Math.floor(idx / 4);
      const y = (row - 1.5) * 2.25;
      const z = Math.sin(idx * 1.1) * 3.1 - colDepth * 2.2;
      const pos = new THREE.Vector3(laneX[lane], y, z);
      nodePositions.set(n.id, pos);

      const radius = n.kind === "agent" ? 0.45 : n.kind === "tool_call" ? 0.38 : 0.32;
      const geo = new THREE.SphereGeometry(radius, 20, 20);
      const col = colorForStatus(n.kind, n.status);
      const mat = new THREE.MeshStandardMaterial({
        color: col,
        emissive: n.status === "BLOCK" ? 0x7f1d1d : 0x000000,
        emissiveIntensity: n.status === "BLOCK" ? 0.5 : 0,
        metalness: 0.35,
        roughness: 0.35,
      });
      const mesh = new THREE.Mesh(geo, mat);
      mesh.position.copy(pos);
      mesh.userData = { raw: n };
      scene.add(mesh);
      clickableMeshes.push(mesh);

      // Node name label floating directly above sphere
      const sprite = makeLabelSprite(n.label, n.status);
      sprite.position.set(pos.x, pos.y + radius + 0.58, pos.z);
      scene.add(sprite);

      if (n.kind === "agent" || n.kind === "tool_call") {
        const ringGeo = new THREE.RingGeometry(radius + 0.14, radius + 0.18, 28);
        const ringMat = new THREE.MeshBasicMaterial({
          color: n.status === "BLOCK" ? 0xe11d48 : 0x71717a,
          side: THREE.DoubleSide,
          transparent: true,
          opacity: 0.45,
        });
        const ring = new THREE.Mesh(ringGeo, ringMat);
        ring.position.copy(pos);
        ring.lookAt(camera.position);
        scene.add(ring);
      }
    }

    // Edges + moving teal particles + red interruption markers
    const particles = [];
    const effectiveEdges = rawNodes.length
      ? rawEdges.filter((e) => visibleIds.has(e.source) && visibleIds.has(e.target))
      : [
          { id: "e1", source: "topo:agent", target: "gateway:core", status: "ACTIVE" },
          { id: "e2", source: "gateway:core", target: "topo:tools", status: "ALLOW" },
        ];

    for (const e of effectiveEdges) {
      const from = nodePositions.get(e.source);
      const to =
        e.target.startsWith("req:") && e.source.startsWith("agent:")
          ? nodePositions.get("gateway:core")
          : nodePositions.get(e.target);

      const pairs =
        e.target.startsWith("req:") && e.source.startsWith("agent:")
          ? [
              [from, nodePositions.get("gateway:core"), "ACTIVE"],
              [nodePositions.get("gateway:core"), nodePositions.get(e.target), e.status],
            ]
          : [[from, to, e.status]];

      for (const [p1, p2, status] of pairs) {
        if (!p1 || !p2) continue;
        const isBlock = status === "BLOCK";
        const isActive = status === "ALLOW" || status === "ACTIVE";
        const lineGeo = new THREE.BufferGeometry().setFromPoints([p1, p2]);
        const lineMat = new THREE.LineBasicMaterial({
          color: isBlock ? 0xe11d48 : 0x94a3b8,
          transparent: true,
          opacity: isBlock ? 0.85 : 0.65,
        });
        scene.add(new THREE.Line(lineGeo, lineMat));

        if (isBlock) {
          const mid = new THREE.Vector3().addVectors(p1, p2).multiplyScalar(0.5);
          const breakMesh = new THREE.Mesh(
            new THREE.OctahedronGeometry(0.18, 0),
            new THREE.MeshBasicMaterial({ color: 0xe11d48 })
          );
          breakMesh.position.copy(mid);
          scene.add(breakMesh);
        } else if (isActive) {
          const pMesh = new THREE.Mesh(
            new THREE.SphereGeometry(0.09, 10, 10),
            new THREE.MeshBasicMaterial({ color: 0x2563eb })
          );
          scene.add(pMesh);
          particles.push({
            mesh: pMesh,
            from: p1,
            to: p2,
            t: Math.random(),
            speed: 0.004 + Math.random() * 0.002,
          });
        }
      }
    }

    const raycaster = new THREE.Raycaster();
    const pointer = new THREE.Vector2();
    const handleClick = (evt) => {
      const rect = renderer.domElement.getBoundingClientRect();
      pointer.x = ((evt.clientX - rect.left) / rect.width) * 2 - 1;
      pointer.y = -((evt.clientY - rect.top) / rect.height) * 2 + 1;
      raycaster.setFromCamera(pointer, camera);
      const hits = raycaster.intersectObjects(clickableMeshes, false);
      if (hits.length > 0) {
        const hitObj = hits[0].object;
        const raw = hitObj.userData?.raw || hitObj.parent?.userData?.raw;
        if (raw) onSelectRef.current?.(raw);
      }
    };
    renderer.domElement.addEventListener("click", handleClick);

    const handleResize = () => {
      if (!container) return;
      const w = container.clientWidth || 720;
      const h = container.clientHeight || 430;
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      renderer.setSize(w, h);
    };
    window.addEventListener("resize", handleResize);

    let animId = 0;
    const animate = () => {
      animId = requestAnimationFrame(animate);
      if (!reduced) {
        gatewayGroup.rotation.y += 0.004;
        gatewayGroup.rotation.x = Math.sin(performance.now() * 0.0004) * 0.12;
        for (const p of particles) {
          p.t = (p.t + p.speed) % 1;
          p.mesh.position.lerpVectors(p.from, p.to, p.t);
        }
      }
      controls.update();
      renderer.render(scene, camera);
    };
    animate();

    return () => {
      cancelAnimationFrame(animId);
      window.removeEventListener("resize", handleResize);
      renderer.domElement.removeEventListener("click", handleClick);
      controls.dispose();
      renderer.dispose();
    };
  }, [graph]);

  return (
    <div
      ref={containerRef}
      className={`${heightClass} relative w-full overflow-hidden rounded-xl border border-[#E2E8F0] bg-white`}
    />
  );
}
