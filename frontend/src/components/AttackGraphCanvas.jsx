import React, { useMemo } from "react";
import { maskIdentitiesInText } from "../utils/formatters";

const COLUMN_ORDER = ["ENTRY", "PRINCIPAL", "ROLE", "RESOURCE"];

const NODE_COLORS = {
  ENTRY: { fill: "#3b1724", stroke: "#f87171", text: "#fecaca", legend: "Entry Point" },
  PRINCIPAL: { fill: "#172554", stroke: "#60a5fa", text: "#dbeafe", legend: "Identity / Principal" },
  ROLE: { fill: "#2e1f0d", stroke: "#fbbf24", text: "#fef3c7", legend: "IAM Role" },
  RESOURCE: { fill: "#0c2438", stroke: "#38bdf8", text: "#e0f2fe", legend: "Cloud Resource" },
};

function truncateLabel(text, maxLen = 26) {
  if (!text) return "";
  return text.length > maxLen ? `${text.slice(0, maxLen - 1)}…` : text;
}

export default function AttackGraphCanvas({
  graph,
  selectedPath,
  isAdminView = false,
}) {
  const nodes = graph?.nodes || [];
  const edges = graph?.edges || [];

  const highlightedNodes = useMemo(
    () => new Set(selectedPath?.node_sequence || []),
    [selectedPath]
  );

  const highlightedEdges = useMemo(() => {
    const set = new Set();
    const seq = selectedPath?.node_sequence || [];
    for (let i = 0; i < seq.length - 1; i += 1) {
      set.add(`${seq[i]}->${seq[i + 1]}`);
    }
    return set;
  }, [selectedPath]);

  const layout = useMemo(() => {
    const columns = {
      ENTRY: [],
      PRINCIPAL: [],
      ROLE: [],
      RESOURCE: [],
    };
    for (const node of nodes) {
      const col = columns[node.node_type] ? node.node_type : "RESOURCE";
      columns[col].push(node);
    }

    const activeColumns = COLUMN_ORDER.filter((col) => columns[col].length > 0);
    const colSpacing = 235;
    const rowSpacing = 84;
    const padX = 32;
    const padY = 44;
    const nodeWidth = 186;
    const nodeHeight = 48;

    const maxRows = Math.max(
      1,
      ...activeColumns.map((col) => columns[col].length)
    );
    const width = Math.max(720, activeColumns.length * colSpacing + padX * 2 - 40);
    const height = Math.max(240, maxRows * rowSpacing + padY * 2);

    const positions = new Map();
    activeColumns.forEach((col, colIdx) => {
      const colNodes = columns[col];
      const totalColHeight = colNodes.length * rowSpacing;
      const startY = (height - totalColHeight) / 2 + rowSpacing / 2 - nodeHeight / 2;

      colNodes.forEach((node, rowIdx) => {
        positions.set(node.id, {
          x: padX + colIdx * colSpacing,
          y: Math.max(24, startY + rowIdx * rowSpacing),
          width: nodeWidth,
          height: nodeHeight,
          col,
        });
      });
    });

    return { width, height, positions, activeColumns };
  }, [nodes]);

  if (nodes.length === 0) {
    return (
      <div className="empty-state">
        No attack-graph nodes were generated from the current cloud snapshot.
      </div>
    );
  }

  return (
    <div className="graph-container">
      <div className="graph-legend" aria-label="Attack graph legend">
        {COLUMN_ORDER.map((type) => {
          const palette = NODE_COLORS[type];
          return (
            <span key={type} className="graph-legend-item">
              <span
                className="graph-legend-swatch"
                style={{
                  backgroundColor: palette.fill,
                  borderColor: palette.stroke,
                }}
              />
              <span>{palette.legend}</span>
            </span>
          );
        })}
      </div>

      <div className="graph-scroll">
        <svg
          className="attack-graph-svg"
          viewBox={`0 0 ${layout.width} ${layout.height}`}
          role="img"
          aria-label="Directed attack path exposure graph"
        >
          <defs>
            <marker
              id="arrow-default"
              markerWidth="8"
              markerHeight="8"
              refX="7"
              refY="4"
              orient="auto"
            >
              <path d="M0,0 L8,4 L0,8 Z" fill="#475569" />
            </marker>
            <marker
              id="arrow-active"
              markerWidth="8"
              markerHeight="8"
              refX="7"
              refY="4"
              orient="auto"
            >
              <path d="M0,0 L8,4 L0,8 Z" fill="#38bdf8" />
            </marker>
          </defs>

          {edges.map((edge) => {
            const src = layout.positions.get(edge.source);
            const dst = layout.positions.get(edge.target);
            if (!src || !dst) return null;

            const x1 = src.x + src.width;
            const y1 = src.y + src.height / 2;
            const x2 = dst.x;
            const y2 = dst.y + dst.height / 2;
            const midX = (x1 + x2) / 2;

            const isHighlighted = highlightedEdges.has(`${edge.source}->${edge.target}`);
            const stroke = isHighlighted ? "#38bdf8" : "#334155";

            return (
              <g key={edge.id}>
                <path
                  d={`M ${x1} ${y1} C ${midX} ${y1}, ${midX} ${y2}, ${x2} ${y2}`}
                  fill="none"
                  stroke={stroke}
                  strokeWidth={isHighlighted ? 2.6 : 1.5}
                  strokeDasharray={edge.verified ? undefined : "5 4"}
                  markerEnd={
                    isHighlighted ? "url(#arrow-active)" : "url(#arrow-default)"
                  }
                />
                <text
                  x={midX}
                  y={(y1 + y2) / 2 - 6}
                  textAnchor="middle"
                  className={`graph-edge-label ${
                    isHighlighted ? "graph-edge-label-active" : ""
                  }`}
                >
                  {edge.relation}
                </text>
              </g>
            );
          })}

          {nodes.map((node) => {
            const pos = layout.positions.get(node.id);
            if (!pos) return null;
            const palette = NODE_COLORS[node.node_type] || NODE_COLORS.RESOURCE;
            const isHighlighted =
              highlightedNodes.size === 0 || highlightedNodes.has(node.id);
            const safeLabel = maskIdentitiesInText(node.label, isAdminView);
            const safeId = maskIdentitiesInText(node.id, isAdminView);

            return (
              <g
                key={node.id}
                opacity={isHighlighted ? 1 : 0.42}
                transform={`translate(${pos.x}, ${pos.y})`}
              >
                <rect
                  width={pos.width}
                  height={pos.height}
                  rx={8}
                  fill={palette.fill}
                  stroke={palette.stroke}
                  strokeWidth={highlightedNodes.has(node.id) ? 2.4 : 1.4}
                />
                <text x={10} y={18} className="graph-node-type" fill={palette.stroke}>
                  {node.node_type}
                </text>
                <text x={10} y={35} className="graph-node-label" fill={palette.text}>
                  {truncateLabel(safeLabel)}
                </text>
                <title>{`${node.node_type}: ${safeId}`}</title>
              </g>
            );
          })}
        </svg>
      </div>
    </div>
  );
}
