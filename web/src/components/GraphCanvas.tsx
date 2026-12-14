import { useCallback, useEffect, useRef, useState } from "react";
import cytoscape, { type Core, type ElementDefinition } from "cytoscape";
import dagre from "cytoscape-dagre";
import {
  AlertTriangle,
  Camera,
  CheckCircle2,
  Crosshair,
  Eye,
  Link2,
  Maximize2,
  Pencil,
  Plus,
  Radio,
  ShieldCheck,
  Tag,
  Trash2,
  X,
  ZoomIn,
  ZoomOut,
} from "lucide-react";
import type {
  ADEdge,
  ADNode,
  AuditFinding,
  Chokepoint,
  ControlGraphData,
  EdgeMetadata,
  NodeType,
} from "../types";

cytoscape.use(dagre);

export type LayoutName = "dagre" | "cose" | "concentric" | "breadthfirst";

interface ContextMenuState {
  x: number;
  y: number;
  kind: "node" | "edge" | "canvas";
  node?: ADNode;
  edge?: ADEdge;
}

interface GraphCanvasProps {
  graphData: ControlGraphData | null;
  edgeCatalog: Record<string, EdgeMetadata>;
  findings?: AuditFinding[];
  chokepoints?: Chokepoint[];
  layout: LayoutName;
  isVisible?: boolean;
  selectedNodeId: string | null;
  selectedEdgeId: string | null;
  highlightedNodeIds?: string[];
  highlightedEdgeIds?: string[];
  revokedEdgeIds: string[];
  onSelectNode: (node: ADNode | null) => void;
  onSelectEdge: (edge: ADEdge | null) => void;
  onSwitchToTier0Paths?: () => void;
  onAddEntity?: () => void;
  onAddRelation?: () => void;
  onConnectNodes?: (sourceId: string, targetId: string) => void;
  onEditNode?: (node: ADNode) => void;
  onDeleteNode?: (nodeId: string) => void;
  onEditEdge?: (edge: ADEdge) => void;
  onDeleteEdge?: (edgeId: string) => void;
  onToggleRevokeEdge?: (edgeId: string) => void;
  onRunWhoControls?: (nodeId: string) => void;
  onRunBlastRadius?: (nodeId: string) => void;
}

const NODE_SHAPES: Record<NodeType, string> = {
  Domain: "hexagon",
  User: "ellipse",
  Group: "round-rectangle",
  Computer: "rectangle",
  OU: "round-rectangle",
  GPO: "round-rectangle",
  Container: "rectangle",
  CertTemplate: "diamond",
  Mailbox: "round-rectangle",
};

const NODE_TYPE_CODE: Record<NodeType, string> = {
  Domain: "DOM",
  User: "USR",
  Group: "GRP",
  Computer: "HOST",
  OU: "OU",
  GPO: "GPO",
  Container: "CN",
  CertTemplate: "PKI",
  Mailbox: "MBX",
};

function getNodeVisuals(node: ADNode): { fill: string; stroke: string } {
  const isRisky =
    node.node_type === "CertTemplate" || Boolean(node.properties?.unconstrained_delegation);
  if (isRisky) {
    return { fill: "#201215", stroke: "#E5484D" };
  }
  if (node.tier === 0) {
    return { fill: "#1C1810", stroke: "#E5A93C" };
  }
  if (node.tier === 1 || node.high_value) {
    return { fill: "#121822", stroke: "#60A5FA" };
  }
  return { fill: "#18191E", stroke: "#52525B" };
}

const SEVERITY_EDGE_COLORS: Record<string, string> = {
  critical: "#E5484D",
  high: "#D97706",
  medium: "#A16207",
  low: "#52525B",
  info: "#3F3F46",
};

const SEVERITY_LABEL_COLORS: Record<string, string> = {
  critical: "#FCA5A5",
  high: "#FDBA74",
  medium: "#FDE68A",
  low: "#A1A1AA",
  info: "#71717A",
};

function buildLayoutConfig(layout: LayoutName): any {
  if (layout === "dagre") {
    return {
      name: "dagre",
      rankDir: "LR",
      nodeSep: 92,
      rankSep: 235,
      edgeSep: 48,
      animate: false,
      fit: true,
      padding: 56,
    };
  }
  if (layout === "cose") {
    return {
      name: "cose",
      animate: false,
      nodeRepulsion: () => 26000,
      idealEdgeLength: () => 220,
      nodeOverlap: 40,
      gravity: 0.25,
      numIter: 800,
      fit: true,
      padding: 56,
    };
  }
  if (layout === "concentric") {
    return {
      name: "concentric",
      animate: false,
      startAngle: Math.PI / 5,
      minNodeSpacing: 115,
      avoidOverlap: true,
      equidistant: false,
      concentric: (ele: any) =>
        ele.data("tier") === 0 ? 10 : ele.data("tier") === 1 ? 5 : 1,
      levelWidth: () => 2,
      fit: true,
      padding: 56,
    };
  }
  return {
    name: "breadthfirst",
    directed: true,
    animate: false,
    spacingFactor: 1.9,
    avoidOverlap: true,
    fit: true,
    padding: 56,
  };
}

export function GraphCanvas({
  graphData,
  edgeCatalog,
  findings = [],
  chokepoints = [],
  layout,
  isVisible = true,
  selectedNodeId,
  selectedEdgeId,
  highlightedNodeIds = [],
  highlightedEdgeIds = [],
  revokedEdgeIds,
  onSelectNode,
  onSelectEdge,
  onSwitchToTier0Paths,
  onAddEntity,
  onAddRelation,
  onConnectNodes,
  onEditNode,
  onDeleteNode,
  onEditEdge,
  onDeleteEdge,
  onToggleRevokeEdge,
  onRunWhoControls,
  onRunBlastRadius,
}: GraphCanvasProps) {
  const wrapperRef = useRef<HTMLDivElement | null>(null);
  const containerRef = useRef<HTMLDivElement | null>(null);
  const cyRef = useRef<Core | null>(null);
  const [showLegend, setShowLegend] = useState(false);
  const [showEdgeLabels, setShowEdgeLabels] = useState(true);
  const [showCorrectionsOverlay, setShowCorrectionsOverlay] = useState(true);
  const [zoomPercent, setZoomPercent] = useState(100);

  // Hovered issue edge quick remediation card
  const [hoveredEdge, setHoveredEdge] = useState<ADEdge | null>(null);

  // Right-click context menu & interactive rubber-band link state
  const [contextMenu, setContextMenu] = useState<ContextMenuState | null>(null);
  const [connectingFrom, setConnectingFrom] = useState<ADNode | null>(null);
  const [hoveredTarget, setHoveredTarget] = useState<ADNode | null>(null);
  const [pointerPos, setPointerPos] = useState<{ x: number; y: number } | null>(null);

  const nodeLookupRef = useRef<Map<string, ADNode>>(new Map());
  const edgeLookupRef = useRef<Map<string, ADEdge>>(new Map());
  const layoutRef = useRef<LayoutName>(layout);
  layoutRef.current = layout;
  const activeLayoutRef = useRef<cytoscape.Layouts | null>(null);
  const wasVisibleRef = useRef<boolean>(isVisible);

  const connectingFromRef = useRef<ADNode | null>(null);
  connectingFromRef.current = connectingFrom;
  const hoveredTargetRef = useRef<ADNode | null>(null);
  hoveredTargetRef.current = hoveredTarget;
  const onConnectNodesRef = useRef(onConnectNodes);
  onConnectNodesRef.current = onConnectNodes;
  const onSelectNodeRef = useRef(onSelectNode);
  onSelectNodeRef.current = onSelectNode;
  const onSelectEdgeRef = useRef(onSelectEdge);
  onSelectEdgeRef.current = onSelectEdge;

  const cancelConnect = useCallback(() => {
    setConnectingFrom(null);
    setHoveredTarget(null);
    setPointerPos(null);
    cyRef.current?.nodes().removeClass("connect-target connect-source");
    cyRef.current?.autoungrabify(false);
  }, []);

  const startConnectFromNode = useCallback(
    (sourceNode: ADNode, initialPoint?: { x: number; y: number }) => {
      const cy = cyRef.current;
      setContextMenu(null);
      if (!onConnectNodesRef.current) return;
      setConnectingFrom(sourceNode);
      setHoveredTarget(null);
      if (cy) {
        cy.autoungrabify(true);
        cy.nodes().removeClass("connect-target connect-source");
        cy.getElementById(sourceNode.id).addClass("connect-source");
        const srcRendered = cy.getElementById(sourceNode.id).renderedPosition();
        setPointerPos(initialPoint ?? { x: srcRendered.x + 60, y: srcRendered.y });
      }
    },
    []
  );

  const completeConnect = useCallback(
    (sourceNode: ADNode, targetNode: ADNode) => {
      if (sourceNode.id === targetNode.id) return;
      cancelConnect();
      onConnectNodesRef.current?.(sourceNode.id, targetNode.id);
    },
    [cancelConnect]
  );

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setContextMenu(null);
        if (connectingFromRef.current) {
          cancelConnect();
        }
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [cancelConnect]);

  const runDecompressedLayout = useCallback((cy: Core, targetLayout: LayoutName) => {
    if (cy.elements().length === 0) return;
    activeLayoutRef.current?.stop();
    cy.resize();
    const layoutRun = cy.layout(buildLayoutConfig(targetLayout));
    activeLayoutRef.current = layoutRun;
    layoutRun.one("layoutstop", () => {
      if (activeLayoutRef.current !== layoutRun) return;
      cy.resize();
      cy.fit(undefined, 56);
      const currentZoom = cy.zoom();
      if (currentZoom < 0.72) {
        cy.zoom({
          level: 0.72,
          renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 },
        });
        cy.center();
      } else if (currentZoom > 1.15) {
        cy.zoom({
          level: 1.0,
          renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 },
        });
        cy.center();
      }
      setZoomPercent(Math.round(cy.zoom() * 100));
    });
    layoutRun.run();
  }, []);

  useEffect(() => {
    if (!containerRef.current) return;
    const cy = cytoscape({
      container: containerRef.current,
      minZoom: 0.25,
      maxZoom: 2.8,
      style: [
        {
          selector: "node",
          style: {
            label: "data(displayLabel)",
            "background-color": "data(fill)",
            shape: "data(shape)" as any,
            width: "data(size)",
            height: "data(size)",
            color: "#F4F4F5",
            "font-family": "IBM Plex Sans, system-ui, sans-serif",
            "font-size": 12.5,
            "font-weight": 500,
            "text-valign": "bottom",
            "text-halign": "center",
            "text-margin-y": 8,
            "text-background-color": "#09090B",
            "text-background-opacity": 0.92,
            "text-background-padding": "2px",
            "text-background-shape": "roundrectangle",
            "border-width": "data(borderWidth)",
            "border-color": "data(stroke)",
            "border-style": "solid",
            "text-max-width": "170px",
            "text-wrap": "wrap",
          },
        },
        // Node involved in an active issue / recommended remediation: crisp dashed outline
        {
          selector: "node.has-issue-outline",
          style: {
            "border-style": "dashed",
            "border-width": 2.5,
          },
        },
        // Node whose staged correction resolves its exposure
        {
          selector: "node.has-staged-fix",
          style: {
            "border-style": "dashed",
            "border-color": "#30A46C",
            "border-width": 2.5,
          },
        },
        {
          selector: "edge",
          style: {
            width: "data(width)",
            "line-color": "data(color)",
            "target-arrow-color": "data(color)",
            "target-arrow-shape": "triangle",
            "arrow-scale": 0.85,
            "curve-style": "bezier",
            "control-point-step-size": 56,
            label: "data(label)",
            "font-family": "IBM Plex Mono, ui-monospace, monospace",
            "font-size": 10,
            "font-weight": 400,
            color: "data(labelColor)",
            "text-rotation": "none",
            "text-margin-y": -10,
            "text-background-color": "#09090B",
            "text-background-opacity": 0.94,
            "text-background-padding": "2px",
            "text-background-shape": "roundrectangle",
            opacity: 0.92,
          },
        },
        // Inherited normal edge: subtle dotted line
        {
          selector: "edge[?isInherited]",
          style: {
            "line-style": "dotted",
          },
        },
        // Compromising issue edge with recommended correction (dashed cut-line outline)
        {
          selector: "edge.recommended-fix",
          style: {
            "line-style": "dashed",
            "line-dash-pattern": [7, 5],
            width: 2.3,
            "text-background-color": "#1A1113",
            "text-border-width": 1,
            "text-border-color": "data(color)",
            "text-border-opacity": 0.75,
            "text-background-padding": "3px",
          },
        },
        // Edge staged for removal in the Remediation Plan (emerald dashed ghost preview)
        {
          selector: "edge.staged-removal",
          style: {
            "line-style": "dashed",
            "line-dash-pattern": [5, 5],
            "line-color": "#30A46C",
            "target-arrow-color": "#30A46C",
            color: "#6EE7B7",
            width: 1.8,
            opacity: 0.78,
            "text-background-color": "#0E1D16",
            "text-border-width": 1,
            "text-border-color": "#30A46C",
            "text-border-opacity": 0.8,
            "text-background-padding": "3px",
          },
        },
        {
          selector: "edge.hide-label",
          style: {
            label: "",
          },
        },
        {
          selector: ".dimmed",
          style: {
            opacity: 0.14,
          },
        },
        {
          selector: ".highlighted",
          style: {
            opacity: 1,
            "z-index": 25,
          },
        },
        {
          selector: "node.highlighted",
          style: {
            "border-width": 3,
            "border-color": "#F4F4F5",
          },
        },
        {
          selector: "node.connect-source",
          style: {
            "border-width": 3.5,
            "border-color": "#60A5FA",
          },
        },
        {
          selector: "node.connect-target",
          style: {
            "border-width": 3.5,
            "border-color": "#30A46C",
            "background-color": "#122019",
          },
        },
        {
          selector: "edge.highlighted",
          style: {
            width: 2.8,
            "line-color": "#60A5FA",
            "target-arrow-color": "#60A5FA",
            color: "#F4F4F5",
            label: "data(label)",
          },
        },
        {
          selector: "edge.hovered",
          style: {
            width: 2.8,
            label: "data(label)",
            "z-index": 35,
            "text-background-color": "#18191E",
            "text-border-width": 1,
            "text-border-color": "#323540",
            "text-border-opacity": 1,
            color: "#F4F4F5",
          },
        },
        {
          selector: "node.hovered",
          style: {
            "border-width": 3,
            "z-index": 30,
          },
        },
        {
          selector: "node:selected",
          style: {
            "border-width": 3,
            "border-color": "#F4F4F5",
            color: "#F4F4F5",
            "z-index": 40,
          },
        },
        {
          selector: "edge:selected",
          style: {
            "line-color": "#F4F4F5",
            "target-arrow-color": "#F4F4F5",
            label: "data(label)",
            color: "#F4F4F5",
            "z-index": 40,
          },
        },
      ],
    });

    cy.on("mousedown", "node", (evt) => {
      const orig = evt.originalEvent as MouseEvent | undefined;
      if (orig?.shiftKey) {
        orig.preventDefault();
        const node = nodeLookupRef.current.get(evt.target.id());
        if (node) {
          startConnectFromNode(node, evt.renderedPosition);
        }
      }
    });

    cy.on("tap", "node", (evt) => {
      setContextMenu(null);
      const id = evt.target.id();
      const node = nodeLookupRef.current.get(id) ?? null;
      if (connectingFromRef.current && node) {
        if (connectingFromRef.current.id !== node.id) {
          completeConnect(connectingFromRef.current, node);
        }
        return;
      }
      onSelectEdgeRef.current(null);
      onSelectNodeRef.current(node);
    });

    cy.on("tap", "edge", (evt) => {
      setContextMenu(null);
      if (connectingFromRef.current) {
        cancelConnect();
        return;
      }
      const id = evt.target.id();
      const edge = edgeLookupRef.current.get(id) ?? null;
      onSelectNodeRef.current(null);
      onSelectEdgeRef.current(edge);
    });

    cy.on("tap", (evt) => {
      setContextMenu(null);
      if (evt.target === cy) {
        if (connectingFromRef.current) {
          cancelConnect();
          return;
        }
        onSelectNodeRef.current(null);
        onSelectEdgeRef.current(null);
      }
    });

    const openCtxMenu = (evt: any, kind: "node" | "edge" | "canvas") => {
      evt.originalEvent?.preventDefault?.();
      setHoveredEdge(null);
      if (connectingFromRef.current) {
        cancelConnect();
        return;
      }
      const rect = wrapperRef.current?.getBoundingClientRect();
      const rawX = evt.renderedPosition?.x ?? 120;
      const rawY = evt.renderedPosition?.y ?? 120;
      const maxW = (rect?.width ?? 800) - 210;
      const maxH = (rect?.height ?? 600) - 210;
      const x = Math.max(8, Math.min(rawX, maxW));
      const y = Math.max(8, Math.min(rawY, maxH));

      if (kind === "node") {
        const node = nodeLookupRef.current.get(evt.target.id());
        if (node) setContextMenu({ x, y, kind: "node", node });
      } else if (kind === "edge") {
        const edge = edgeLookupRef.current.get(evt.target.id());
        if (edge) setContextMenu({ x, y, kind: "edge", edge });
      } else {
        setContextMenu({ x, y, kind: "canvas" });
      }
    };

    cy.on("cxttap", "node", (evt) => openCtxMenu(evt, "node"));
    cy.on("cxttap", "edge", (evt) => openCtxMenu(evt, "edge"));
    cy.on("cxttap", (evt) => {
      if (evt.target === cy) openCtxMenu(evt, "canvas");
    });

    cy.on("mouseover", "edge", (evt) => {
      evt.target.addClass("hovered");
      const ed = edgeLookupRef.current.get(evt.target.id()) ?? null;
      setHoveredEdge(ed);
    });
    cy.on("mouseout", "edge", (evt) => {
      evt.target.removeClass("hovered");
      setHoveredEdge(null);
    });

    cy.on("mouseover", "node", (evt) => {
      const node = nodeLookupRef.current.get(evt.target.id()) ?? null;
      if (connectingFromRef.current && node && node.id !== connectingFromRef.current.id) {
        evt.target.addClass("connect-target");
        setHoveredTarget(node);
      } else {
        evt.target.addClass("hovered");
      }
    });

    cy.on("mouseout", "node", (evt) => {
      evt.target.removeClass("hovered connect-target");
      if (hoveredTargetRef.current?.id === evt.target.id()) {
        setHoveredTarget(null);
      }
    });

    cy.on("zoom", () => {
      setZoomPercent(Math.round(cy.zoom() * 100));
    });

    cyRef.current = cy;

    let lastObservedWidth = containerRef.current.getBoundingClientRect().width;
    const resizeObserver = new ResizeObserver(() => {
      if (!cyRef.current || !containerRef.current) return;
      const rect = containerRef.current.getBoundingClientRect();
      if (rect.width > 0 && rect.height > 0) {
        const cyInst = cyRef.current;
        cyInst.resize();
        if (Math.abs(rect.width - lastObservedWidth) > 40 && cyInst.elements().length > 0) {
          cyInst.fit(undefined, 40);
          const z = cyInst.zoom();
          if (z > 1.15) {
            cyInst.zoom({ level: 1.0, renderedPosition: { x: cyInst.width() / 2, y: cyInst.height() / 2 } });
            cyInst.center();
          }
          setZoomPercent(Math.round(cyInst.zoom() * 100));
        }
        lastObservedWidth = rect.width;
      }
    });
    resizeObserver.observe(containerRef.current);

    if (window.innerWidth >= 1280) {
      setShowLegend(true);
    }

    return () => {
      resizeObserver.disconnect();
      cy.destroy();
      cyRef.current = null;
    };
  }, [cancelConnect, completeConnect, startConnectFromNode]);

  useEffect(() => {
    const cy = cyRef.current;
    const becameVisible = isVisible && !wasVisibleRef.current;
    wasVisibleRef.current = isVisible;
    if (!cy || !becameVisible) return;
    const raf = requestAnimationFrame(() => {
      cy.resize();
      if (cy.elements().length > 0) {
        runDecompressedLayout(cy, layoutRef.current);
      }
    });
    return () => cancelAnimationFrame(raf);
  }, [isVisible, runDecompressedLayout]);

  useEffect(() => {
    const cy = cyRef.current;
    if (!cy) return;

    cancelConnect();
    setContextMenu(null);
    setHoveredEdge(null);
    cy.elements().remove();
    nodeLookupRef.current.clear();
    edgeLookupRef.current.clear();

    if (!graphData || graphData.nodes.length === 0) return;

    const revokedSet = new Set(revokedEdgeIds);

    // Build sets of edges/nodes flagged by active findings or high-impact chokepoints
    const recommendedFixEdgeIds = new Set<string>();
    const issueNodeIds = new Set<string>();
    for (const f of findings) {
      for (const eid of f.affected_edges) recommendedFixEdgeIds.add(eid);
      if (f.severity === "critical" || f.severity === "high") {
        for (const nid of f.affected_nodes) issueNodeIds.add(nid);
      }
    }
    for (const cp of chokepoints) {
      if (cp.principals_disconnected > 0) {
        recommendedFixEdgeIds.add(cp.edge_id);
        issueNodeIds.add(cp.source_id);
        issueNodeIds.add(cp.target_id);
      }
    }

    const stagedTouchNodes = new Set<string>();
    for (const e of graphData.edges) {
      if (revokedSet.has(e.id)) {
        stagedTouchNodes.add(e.source);
        stagedTouchNodes.add(e.target);
      }
    }

    const elements: ElementDefinition[] = [];

    for (const node of graphData.nodes) {
      nodeLookupRef.current.set(node.id, node);
      const vis = getNodeVisuals(node);
      const code = NODE_TYPE_CODE[node.node_type] ?? "OBJ";
      const classes: string[] = [];
      if (showCorrectionsOverlay) {
        if (stagedTouchNodes.has(node.id)) {
          classes.push("has-staged-fix");
        } else if (issueNodeIds.has(node.id) && node.tier !== 0) {
          classes.push("has-issue-outline");
        }
      }
      elements.push({
        data: {
          id: node.id,
          displayLabel: `${node.name}\n[${code}]`,
          nodeType: node.node_type,
          tier: node.tier,
          fill: vis.fill,
          stroke: vis.stroke,
          shape: NODE_SHAPES[node.node_type] ?? "ellipse",
          size: node.tier === 0 ? 40 : 34,
          borderWidth: node.tier === 0 || node.high_value ? 2.5 : 1.75,
        },
        classes: classes.join(" "),
      });
    }

    for (const edge of graphData.edges) {
      const isStaged = revokedSet.has(edge.id);
      // When Corrections overlay is OFF, staged removals disappear cleanly to show post-fix graph.
      // When Corrections overlay is ON, staged removals stay visible as green dashed ghost edges.
      if (isStaged && !showCorrectionsOverlay) continue;

      edgeLookupRef.current.set(edge.id, edge);
      const meta = edgeCatalog[edge.edge_type];
      const sev = meta?.severity ?? "info";
      const isRecommendedFix =
        showCorrectionsOverlay &&
        !isStaged &&
        recommendedFixEdgeIds.has(edge.id) &&
        !meta?.is_structural;

      const edgeClasses: string[] = [];
      let labelText = edge.edge_type;
      if (isStaged) {
        edgeClasses.push("staged-removal");
        labelText = `REVOKE: ${edge.edge_type}`;
      } else if (isRecommendedFix) {
        edgeClasses.push("recommended-fix");
        labelText = `FIX: ${edge.edge_type}`;
      }

      elements.push({
        data: {
          id: edge.id,
          source: edge.source,
          target: edge.target,
          label: labelText,
          color: SEVERITY_EDGE_COLORS[sev] ?? "#3F3F46",
          labelColor: SEVERITY_LABEL_COLORS[sev] ?? "#71717A",
          width: sev === "critical" ? 2.1 : sev === "high" ? 1.7 : 1.25,
          isInherited: edge.is_inherited,
        },
        classes: edgeClasses.join(" "),
      });
    }

    cy.add(elements);
    if (!showEdgeLabels) {
      cy.edges().addClass("hide-label");
    }

    const raf = requestAnimationFrame(() => {
      runDecompressedLayout(cy, layout);
    });
    return () => cancelAnimationFrame(raf);
  }, [
    graphData,
    edgeCatalog,
    findings,
    chokepoints,
    layout,
    revokedEdgeIds,
    showCorrectionsOverlay,
    runDecompressedLayout,
    cancelConnect,
  ]);

  useEffect(() => {
    const cy = cyRef.current;
    if (!cy) return;
    if (showEdgeLabels) {
      cy.edges().removeClass("hide-label");
    } else {
      cy.edges().addClass("hide-label");
    }
  }, [showEdgeLabels]);

  useEffect(() => {
    const cy = cyRef.current;
    if (!cy) return;

    cy.elements().removeClass("highlighted dimmed");
    if (highlightedNodeIds.length > 0 || highlightedEdgeIds.length > 0) {
      cy.elements().addClass("dimmed");
      for (const nid of highlightedNodeIds) {
        cy.getElementById(nid).removeClass("dimmed").addClass("highlighted");
      }
      for (const eid of highlightedEdgeIds) {
        cy.getElementById(eid).removeClass("dimmed").addClass("highlighted");
      }
    }

    cy.elements().unselect();
    if (selectedNodeId) {
      cy.getElementById(selectedNodeId).select();
    } else if (selectedEdgeId) {
      cy.getElementById(selectedEdgeId).select();
    }
  }, [highlightedNodeIds, highlightedEdgeIds, selectedNodeId, selectedEdgeId]);

  const handleMouseMove = (e: React.MouseEvent<HTMLDivElement>) => {
    if (!connectingFrom || !wrapperRef.current) return;
    const rect = wrapperRef.current.getBoundingClientRect();
    setPointerPos({ x: e.clientX - rect.left, y: e.clientY - rect.top });
  };

  const handleMouseUp = () => {
    if (!connectingFrom) return;
    if (hoveredTarget && hoveredTarget.id !== connectingFrom.id) {
      completeConnect(connectingFrom, hoveredTarget);
    }
  };

  const handleZoomIn = () => {
    const cy = cyRef.current;
    if (!cy) return;
    cy.zoom({
      level: Math.min(2.8, cy.zoom() * 1.25),
      renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 },
    });
  };
  const handleZoomOut = () => {
    const cy = cyRef.current;
    if (!cy) return;
    cy.zoom({
      level: Math.max(0.25, cy.zoom() * 0.8),
      renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 },
    });
  };
  const handleResetReadableZoom = () => {
    const cy = cyRef.current;
    if (!cy) return;
    cy.zoom({
      level: 1.0,
      renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 },
    });
    cy.center();
  };
  const handleFit = () => cyRef.current?.fit(undefined, 52);
  const handleExportPng = () => {
    const cy = cyRef.current;
    if (!cy) return;
    const png = cy.png({ bg: "#09090B", full: true, scale: 2 });
    const a = document.createElement("a");
    a.href = png;
    a.download = "adcp-control-graph.png";
    a.click();
  };

  let lineCoords: { x1: number; y1: number; x2: number; y2: number } | null = null;
  if (connectingFrom && pointerPos && cyRef.current) {
    const srcEle = cyRef.current.getElementById(connectingFrom.id);
    if (srcEle.length > 0) {
      const p1 = srcEle.renderedPosition();
      let p2 = pointerPos;
      if (hoveredTarget) {
        const tgtEle = cyRef.current.getElementById(hoveredTarget.id);
        if (tgtEle.length > 0) {
          p2 = tgtEle.renderedPosition();
        }
      }
      lineCoords = { x1: p1.x, y1: p1.y, x2: p2.x, y2: p2.y };
    }
  }

  const isEmpty = !graphData || graphData.nodes.length === 0;
  const isTruncated = Boolean(graphData?.meta?.truncated);
  const totalNodesMeta = Number(graphData?.meta?.total_nodes ?? 0);
  const shownNodesMeta = Number(graphData?.meta?.shown_nodes ?? 0);

  const hoveredEdgeMeta = hoveredEdge ? edgeCatalog[hoveredEdge.edge_type] : null;
  const showHoverCorrectionHint =
    showCorrectionsOverlay &&
    hoveredEdge &&
    hoveredEdgeMeta &&
    !hoveredEdgeMeta.is_structural &&
    !connectingFrom &&
    !contextMenu;

  return (
    <div
      ref={wrapperRef}
      onMouseMove={handleMouseMove}
      onMouseUp={handleMouseUp}
      onMouseLeave={() => setHoveredEdge(null)}
      onContextMenu={(e) => e.preventDefault()}
      className={`relative h-full w-full overflow-hidden bg-[#09090B] ${
        connectingFrom ? "cursor-crosshair" : ""
      }`}
      data-ui
    >
      <div
        ref={containerRef}
        className="h-full w-full"
        role="region"
        aria-label="Active Directory control path graph canvas"
      />

      {/* Live Rubber-Band Arrow Overlay */}
      {lineCoords && (
        <svg className="pointer-events-none absolute inset-0 z-20 h-full w-full">
          <defs>
            <marker
              id="adcp-connect-arrow"
              markerWidth="10"
              markerHeight="8"
              refX="8"
              refY="4"
              orient="auto"
            >
              <polygon
                points="0 0, 10 4, 0 8"
                fill={hoveredTarget ? "#30A46C" : "#60A5FA"}
              />
            </marker>
          </defs>
          <line
            x1={lineCoords.x1}
            y1={lineCoords.y1}
            x2={lineCoords.x2}
            y2={lineCoords.y2}
            stroke={hoveredTarget ? "#30A46C" : "#60A5FA"}
            strokeWidth={2}
            strokeDasharray="6 4"
            markerEnd="url(#adcp-connect-arrow)"
          />
        </svg>
      )}

      {/* Active Connect Mode Banner */}
      {connectingFrom && (
        <div className="absolute left-1/2 top-14 z-30 flex -translate-x-1/2 items-center gap-3 rounded-[5px] border border-[#323540] bg-[#111215] px-3.5 py-2 text-xs text-[#F4F4F5]">
          <Link2 className="h-3.5 w-3.5 text-[#60A5FA]" />
          <span>
            {hoveredTarget ? (
              <>
                Connect <strong>{connectingFrom.name}</strong> to{" "}
                <strong className="text-[#30A46C]">{hoveredTarget.name}</strong> (click or release)
              </>
            ) : (
              <>
                Drag or click target entity to connect from{" "}
                <strong>{connectingFrom.name}</strong> (Esc to cancel)
              </>
            )}
          </span>
          <button
            onClick={cancelConnect}
            aria-label="Cancel connection"
            className="flex h-6 w-6 items-center justify-center rounded text-[#9CA3AF] hover:bg-[#202229] hover:text-[#F4F4F5]"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      {/* Hover Recommended Correction Callout (bottom-right) */}
      {showHoverCorrectionHint && hoveredEdge && hoveredEdgeMeta && (
        <div className="pointer-events-none absolute bottom-14 right-4 z-20 max-w-sm rounded-[6px] border border-[#323540] bg-[#111215] p-3 text-xs">
          <div className="flex items-center gap-1.5 font-medium text-[#F4F4F5]">
            {revokedEdgeIds.includes(hoveredEdge.id) ? (
              <>
                <CheckCircle2 className="h-3.5 w-3.5 text-[#30A46C]" />
                <span>Staged in Remediation Plan</span>
              </>
            ) : (
              <>
                <ShieldCheck className="h-3.5 w-3.5 text-[#E5A93C]" />
                <span>Recommended correction: {hoveredEdge.edge_type}</span>
              </>
            )}
          </div>
          <p className="mt-1 leading-relaxed text-[#9CA3AF]">{hoveredEdgeMeta.remediation}</p>
        </div>
      )}

      {/* Right-Click Context Menu */}
      {contextMenu && (
        <div
          role="menu"
          style={{ left: contextMenu.x, top: contextMenu.y }}
          className="absolute z-40 w-52 rounded-[6px] border border-[#323540] bg-[#111215] p-1 text-xs text-[#D4D4D8]"
        >
          {contextMenu.kind === "node" && contextMenu.node && (
            <>
              <div className="truncate border-b border-[#22242C] px-2.5 py-1.5 text-[11px] font-medium text-[#828A97]">
                {contextMenu.node.name}
              </div>
              <button data-admin=""
                role="menuitem"
                onClick={() => startConnectFromNode(contextMenu.node!)}
                className="flex h-8 w-full items-center gap-2 rounded-[4px] px-2.5 text-left font-medium text-[#F4F4F5] hover:bg-[#202229]"
              >
                <Link2 className="h-3.5 w-3.5 text-[#60A5FA]" />
                Create relation...
              </button>
              {onEditNode && (
                <button data-admin=""
                  role="menuitem"
                  onClick={() => {
                    const n = contextMenu.node!;
                    setContextMenu(null);
                    onEditNode(n);
                  }}
                  className="flex h-8 w-full items-center gap-2 rounded-[4px] px-2.5 text-left hover:bg-[#202229] hover:text-[#F4F4F5]"
                >
                  <Pencil className="h-3.5 w-3.5 text-[#9CA3AF]" />
                  Edit entity
                </button>
              )}
              {onRunWhoControls && (
                <button
                  role="menuitem"
                  onClick={() => {
                    const n = contextMenu.node!;
                    setContextMenu(null);
                    onRunWhoControls(n.id);
                  }}
                  className="flex h-8 w-full items-center gap-2 rounded-[4px] px-2.5 text-left hover:bg-[#202229] hover:text-[#F4F4F5]"
                >
                  <Crosshair className="h-3.5 w-3.5 text-[#9CA3AF]" />
                  Show controllers
                </button>
              )}
              {onRunBlastRadius && (
                <button
                  role="menuitem"
                  onClick={() => {
                    const n = contextMenu.node!;
                    setContextMenu(null);
                    onRunBlastRadius(n.id);
                  }}
                  className="flex h-8 w-full items-center gap-2 rounded-[4px] px-2.5 text-left hover:bg-[#202229] hover:text-[#F4F4F5]"
                >
                  <Radio className="h-3.5 w-3.5 text-[#9CA3AF]" />
                  Show blast radius
                </button>
              )}
              {onDeleteNode && (
                <button data-admin=""
                  role="menuitem"
                  onClick={() => {
                    const n = contextMenu.node!;
                    setContextMenu(null);
                    onDeleteNode(n.id);
                  }}
                  className="mt-0.5 flex h-8 w-full items-center gap-2 rounded-[4px] border-t border-[#22242C] px-2.5 text-left text-[#FCA5A5] hover:bg-[#201215]"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                  Delete entity
                </button>
              )}
            </>
          )}

          {contextMenu.kind === "edge" && contextMenu.edge && (
            <>
              <div className="truncate border-b border-[#22242C] px-2.5 py-1.5 font-mono text-[11px] text-[#828A97]">
                {contextMenu.edge.edge_type}
              </div>
              {onEditEdge && (
                <button data-admin=""
                  role="menuitem"
                  onClick={() => {
                    const ed = contextMenu.edge!;
                    setContextMenu(null);
                    onEditEdge(ed);
                  }}
                  className="flex h-8 w-full items-center gap-2 rounded-[4px] px-2.5 text-left hover:bg-[#202229] hover:text-[#F4F4F5]"
                >
                  <Pencil className="h-3.5 w-3.5 text-[#9CA3AF]" />
                  Edit relationship
                </button>
              )}
              {onToggleRevokeEdge && (
                <button
                  role="menuitem"
                  onClick={() => {
                    const ed = contextMenu.edge!;
                    setContextMenu(null);
                    onToggleRevokeEdge(ed.id);
                  }}
                  className="flex h-8 w-full items-center gap-2 rounded-[4px] px-2.5 text-left hover:bg-[#202229] hover:text-[#F4F4F5]"
                >
                  <Plus className="h-3.5 w-3.5 text-[#9CA3AF]" />
                  {revokedEdgeIds.includes(contextMenu.edge.id)
                    ? "Remove from plan"
                    : "Stage removal in plan"}
                </button>
              )}
              {onDeleteEdge && (
                <button data-admin=""
                  role="menuitem"
                  onClick={() => {
                    const ed = contextMenu.edge!;
                    setContextMenu(null);
                    onDeleteEdge(ed.id);
                  }}
                  className="mt-0.5 flex h-8 w-full items-center gap-2 rounded-[4px] border-t border-[#22242C] px-2.5 text-left text-[#FCA5A5] hover:bg-[#201215]"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                  Delete relationship
                </button>
              )}
            </>
          )}

          {contextMenu.kind === "canvas" && (
            <>
              {onAddEntity && (
                <button data-admin=""
                  role="menuitem"
                  onClick={() => {
                    setContextMenu(null);
                    onAddEntity();
                  }}
                  className="flex h-8 w-full items-center gap-2 rounded-[4px] px-2.5 text-left font-medium text-[#F4F4F5] hover:bg-[#202229]"
                >
                  <Plus className="h-3.5 w-3.5 text-[#9CA3AF]" />
                  New entity
                </button>
              )}
              <button
                role="menuitem"
                onClick={() => {
                  setContextMenu(null);
                  handleFit();
                }}
                className="flex h-8 w-full items-center gap-2 rounded-[4px] px-2.5 text-left hover:bg-[#202229] hover:text-[#F4F4F5]"
              >
                <Maximize2 className="h-3.5 w-3.5 text-[#9CA3AF]" />
                Fit graph to view
              </button>
            </>
          )}
        </div>
      )}

      {isEmpty && (
        <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center px-6 text-center">
          <p className="text-sm font-medium text-[#F4F4F5]">
            No control paths match the current query.
          </p>
          <p className="mt-1 max-w-md text-xs text-[#9CA3AF]">
            Check the query filters and available evidence in Findings.
          </p>
        </div>
      )}

      {isTruncated && (
        <div className="absolute left-3 right-3 top-14 z-20 flex flex-wrap items-center justify-between gap-2 rounded-[5px] border border-[#E5A93C]/40 bg-[#111215] px-3 py-2 text-xs text-[#F4F4F5] sm:left-4 sm:right-auto sm:max-w-lg">
          <div className="flex items-center gap-2">
            <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-[#E5A93C]" />
            <span>
              Showing <strong className="tabular-nums">{shownNodesMeta}</strong> highest-risk
              objects of <strong className="tabular-nums">{totalNodesMeta}</strong> total.
            </span>
          </div>
          {onSwitchToTier0Paths && (
            <button
              onClick={onSwitchToTier0Paths}
              className="rounded-[5px] border border-[#323540] bg-[#18191E] px-2.5 py-1 text-xs font-medium text-[#F4F4F5] hover:bg-[#202229]"
            >
              Show Tier-0 Paths
            </button>
          )}
        </div>
      )}

      {/* Top Canvas Controls Row (wraps cleanly on narrow mobile viewports without overlapping) */}
      <div className="pointer-events-none absolute inset-x-3 top-3 z-10 flex flex-wrap items-center justify-between gap-2 sm:inset-x-4 sm:top-4">
        {/* Subtle Top-Left Status Strip + Inline Graph Authoring Controls */}
        <div className="pointer-events-auto flex flex-wrap items-center gap-2">
          {graphData && (
            <div className="flex items-center gap-2.5 rounded-[5px] border border-[#22242C] bg-[#111215] px-2.5 py-1.5 text-xs tabular-nums text-[#9CA3AF]">
              <span>
                <strong className="font-medium text-[#F4F4F5]">{graphData.nodes.length}</strong>{" "}
                nodes
              </span>
              <span className="text-[#323540]">/</span>
              <span>
                <strong className="font-medium text-[#F4F4F5]">{graphData.edges.length}</strong>{" "}
                edges
              </span>
              <span className="text-[#323540]">/</span>
              <span>{zoomPercent}%</span>
              {highlightedNodeIds.length > 0 && (
                <>
                  <span className="text-[#323540]">/</span>
                  <span className="text-[#60A5FA]">Filtered path</span>
                </>
              )}
            </div>
          )}

          {onAddEntity && (
            <button data-admin=""
              onClick={onAddEntity}
              className="flex h-8 items-center gap-1 rounded-[5px] border border-[#323540] bg-[#18191E] px-2.5 text-xs font-medium text-[#F4F4F5] transition-colors hover:bg-[#202229]"
            >
              <Plus className="h-3.5 w-3.5" />
              Entity
            </button>
          )}

          {onAddRelation && (
            <button data-admin=""
              onClick={onAddRelation}
              className="flex h-8 items-center gap-1 rounded-[5px] border border-[#22242C] bg-[#111215] px-2.5 text-xs font-medium text-[#D4D4D8] transition-colors hover:border-[#323540] hover:bg-[#202229] hover:text-[#F4F4F5]"
            >
              <Link2 className="h-3.5 w-3.5" />
              Relation
            </button>
          )}
        </div>

        {/* Compact Neutral Canvas Toolbar */}
        <div className="pointer-events-auto flex items-center gap-0.5 rounded-[5px] border border-[#22242C] bg-[#111215] p-0.5">
        <button
          onClick={() => setShowCorrectionsOverlay((v) => !v)}
          aria-label="Toggle issue and correction dashed outlines"
          aria-pressed={showCorrectionsOverlay}
          title="Toggle dashed issue & recommended correction overlay"
          className={`flex h-9 items-center gap-1.5 rounded-[4px] px-2.5 text-xs font-medium transition-colors ${
            showCorrectionsOverlay
              ? "bg-[#202229] text-[#F4F4F5]"
              : "text-[#9CA3AF] hover:bg-[#202229] hover:text-[#F4F4F5]"
          }`}
        >
          <ShieldCheck className="h-3.5 w-3.5 text-[#30A46C]" />
          <span className="hidden sm:inline">Fixes</span>
        </button>
        <button
          onClick={handleZoomIn}
          aria-label="Zoom in"
          title="Zoom in"
          className="flex h-9 w-9 items-center justify-center rounded-[4px] text-[#9CA3AF] transition-colors hover:bg-[#202229] hover:text-[#F4F4F5]"
        >
          <ZoomIn className="h-3.5 w-3.5" />
        </button>
        <button
          onClick={handleZoomOut}
          aria-label="Zoom out"
          title="Zoom out"
          className="flex h-9 w-9 items-center justify-center rounded-[4px] text-[#9CA3AF] transition-colors hover:bg-[#202229] hover:text-[#F4F4F5]"
        >
          <ZoomOut className="h-3.5 w-3.5" />
        </button>
        <button
          onClick={handleResetReadableZoom}
          aria-label="Reset to 100% zoom"
          title="Reset to 100% zoom"
          className="flex h-9 min-w-9 items-center justify-center rounded-[4px] px-1.5 text-xs font-medium tabular-nums text-[#9CA3AF] transition-colors hover:bg-[#202229] hover:text-[#F4F4F5]"
        >
          1:1
        </button>
        <button
          onClick={handleFit}
          aria-label="Fit entire graph"
          title="Fit entire graph"
          className="flex h-9 w-9 items-center justify-center rounded-[4px] text-[#9CA3AF] transition-colors hover:bg-[#202229] hover:text-[#F4F4F5]"
        >
          <Maximize2 className="h-3.5 w-3.5" />
        </button>
        <button
          onClick={() => setShowEdgeLabels((v) => !v)}
          aria-label="Toggle edge labels"
          aria-pressed={showEdgeLabels}
          title="Toggle edge labels"
          className={`flex h-9 w-9 items-center justify-center rounded-[4px] transition-colors ${
            showEdgeLabels
              ? "bg-[#202229] text-[#F4F4F5]"
              : "text-[#9CA3AF] hover:bg-[#202229] hover:text-[#F4F4F5]"
          }`}
        >
          <Tag className="h-3.5 w-3.5" />
        </button>
        <button
          onClick={handleExportPng}
          aria-label="Export PNG"
          title="Export PNG"
          className="flex h-9 w-9 items-center justify-center rounded-[4px] text-[#9CA3AF] transition-colors hover:bg-[#202229] hover:text-[#F4F4F5]"
        >
          <Camera className="h-3.5 w-3.5" />
        </button>
        <button
          onClick={() => setShowLegend((s) => !s)}
          aria-label="Toggle legend"
          aria-pressed={showLegend}
          title="Toggle legend"
          className={`flex h-9 w-9 items-center justify-center rounded-[4px] transition-colors ${
            showLegend
              ? "bg-[#202229] text-[#F4F4F5]"
              : "text-[#9CA3AF] hover:bg-[#202229] hover:text-[#F4F4F5]"
          }`}
        >
          <Eye className="h-3.5 w-3.5" />
        </button>
        </div>
      </div>

      {/* Restraint Legend: Dashed Visual Grammar */}
      {showLegend && (
        <div className="absolute bottom-3 left-3 rounded-[5px] border border-[#22242C] bg-[#111215] px-3 py-2.5 text-xs text-[#9CA3AF] sm:bottom-4 sm:left-4">
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5">
            <span className="flex items-center gap-1.5">
              <span className="h-2.5 w-2.5 rounded-full border-2 border-[#E5A93C] bg-[#1C1810]" />
              Tier 0
            </span>
            <span className="flex items-center gap-1.5">
              <span className="h-2.5 w-2.5 rounded-full border-2 border-dashed border-[#60A5FA] bg-[#121822]" />
              Entity with issue
            </span>
            <span className="flex items-center gap-1.5">
              <span className="h-0.5 w-4 border-t-2 border-dashed border-[#E5484D]" />
              Recommended fix (revoke)
            </span>
            <span className="flex items-center gap-1.5">
              <span className="h-0.5 w-4 border-t-2 border-dashed border-[#30A46C]" />
              Staged in plan
            </span>
            <span className="flex items-center gap-1.5">
              <span className="h-0.5 w-3 bg-[#52525B]" />
              Structural
            </span>
            {onConnectNodes && (
              <>
                <span className="text-[#323540]">|</span>
                <span className="text-[#828A97]">Right-click or Shift+drag to connect</span>
              </>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
