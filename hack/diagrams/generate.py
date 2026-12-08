#!/usr/bin/env python3
"""Generate the documentation diagrams.

Writes each diagram as draw.io XML to docs/img/<name>.drawio, then exports
it to docs/img/<name>.png with the draw.io desktop app's CLI, which the docs
embed. The .drawio files are kept so a diagram can also be edited by hand in
draw.io; edits made that way are lost the next time this script runs, so
change the diagram here instead.

    python3 hack/diagrams/generate.py            # write XML and export PNGs
    python3 hack/diagrams/generate.py --xml-only # write XML only

The draw.io binary is found on PATH (drawio, draw.io) or at the macOS app
path; set DRAWIO to point elsewhere. `make docs-diagrams` runs this.

Boxes carry vendor icons: Kubernetes ones from draw.io's built-in shape
library, and the logos in hack/diagrams/icons/ (which draw.io has no stencil
for) embedded as data URIs.
"""

import argparse
import base64
import os
import shutil
import subprocess
import sys
from pathlib import Path
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "docs" / "img"
ICONS = Path(__file__).resolve().parent / "icons"

# A small palette, so the diagrams read as one set.
OPERATOR = "fillColor=#dae8fc;strokeColor=#6c8ebf;"
HOME = "fillColor=#d5e8d4;strokeColor=#82b366;"
SATELLITE = "fillColor=#fff2cc;strokeColor=#d6b656;"
NETWORK = "fillColor=#e1d5e7;strokeColor=#9673a6;"
LOST = "fillColor=#f8cecc;strokeColor=#b85450;"
NEUTRAL = "fillColor=#f5f5f5;strokeColor=#666666;"
CR = "fillColor=#ffe6cc;strokeColor=#d79b00;"
NOTE = "text;html=1;align=left;verticalAlign=top;fontColor=#666666;fontSize=12;whiteSpace=wrap;"

BOX = "rounded=1;whiteSpace=wrap;html=1;arcSize=8;fontSize=13;"
GROUP = ("rounded=1;whiteSpace=wrap;html=1;arcSize=3;verticalAlign=top;"
         "align=left;spacingLeft=10;spacingTop=4;fontStyle=1;fontSize=13;")
EDGE = ("edgeStyle=orthogonalEdgeStyle;rounded=1;html=1;endArrow=block;"
        "endFill=1;fontSize=11;labelBackgroundColor=#ffffff;")
DASHED = EDGE + "dashed=1;"
BOTH = EDGE + "startArrow=block;startFill=1;strokeWidth=2;"


def _logo(name):
    data = base64.b64encode((ICONS / f"{name}.svg").read_bytes()).decode()
    return f"shape=image;imageAspect=1;aspect=fixed;image=data:image/svg+xml,{data};"


def _k8s(icon):
    return ("shape=mxgraph.kubernetes.icon2;aspect=fixed;fillColor=#2875E2;"
            f"strokeColor=#ffffff;prIcon={icon};")


# Icon styles, by what they stand for.
ICON = {
    "valkey": _logo("valkey"),
    "cilium": _logo("cilium"),
    "deploy": _k8s("deploy"),
    "crd": _k8s("crd"),
    "ns": _k8s("ns"),
    "pod": _k8s("pod"),
    "svc": _k8s("svc"),
    "user": _k8s("user"),
    "k8s": ("shape=mxgraph.kubernetes.icon;aspect=fixed;fillColor=#2875E2;"
            "strokeColor=#ffffff;prIcon=master;"),
}
ICON_GAP = 6


class Diagram:
    """Collects cells and renders a single-page draw.io file."""

    def __init__(self, name, title):
        self.name = name
        self.title = title
        self.cells = []
        self.next_id = 2

    def _id(self):
        self.next_id += 1
        return f"c{self.next_id}"

    def box(self, label, x, y, w, h, style, icons=(), size=28, place="left"):
        """Adds a box, with icons at its left, centred vertically ("left"),
        across its top ("top"), or at its top-left corner ("corner", for
        groups); the label is padded to clear them."""
        if icons:
            span = len(icons) * size + (len(icons) - 1) * ICON_GAP
            if place == "top":
                style += f"spacingTop={size + 8};"
                ix, iy = x + (w - span) / 2, y + 10
            elif place == "corner":
                style += f"spacingLeft={span + 16};spacingTop=8;"
                ix, iy = x + 8, y + 6
            else:
                style += f"spacingLeft={span + 14};"
                ix, iy = x + 10, y + (h - size) / 2
        cid = self._cell(label, x, y, w, h,
                         (BOX if "verticalAlign=top" not in style and not style.startswith("text;")
                          else "") + style)
        for i, icon in enumerate(icons):
            self._cell("", ix + i * (size + ICON_GAP), iy, size, size,
                       "html=1;" + ICON[icon])
        return cid

    def _cell(self, label, x, y, w, h, style):
        cid = self._id()
        self.cells.append(
            f'<mxCell id="{cid}" value="{escape(label, {chr(34): "&quot;"})}" '
            f'style="{style}" vertex="1" parent="1">'
            f'<mxGeometry x="{x}" y="{y}" width="{w}" height="{h}" as="geometry"/></mxCell>')
        return cid

    def group(self, label, x, y, w, h, colors, icons=()):
        return self.box(label, x, y, w, h, GROUP + colors, icons, size=26, place="corner")

    def text(self, label, x, y, w, h):
        return self.box(label, x, y, w, h, NOTE)

    def edge(self, src, dst, label="", style=EDGE, exit=None, entry=None):
        cid = self._id()
        extra = ""
        if exit:
            extra += f"exitX={exit[0]};exitY={exit[1]};exitDx=0;exitDy=0;"
        if entry:
            extra += f"entryX={entry[0]};entryY={entry[1]};entryDx=0;entryDy=0;"
        self.cells.append(
            f'<mxCell id="{cid}" value="{escape(label, {chr(34): "&quot;"})}" '
            f'style="{style}{extra}" edge="1" parent="1" source="{src}" target="{dst}">'
            f'<mxGeometry relative="1" as="geometry"/></mxCell>')
        return cid

    def xml(self):
        body = "\n        ".join(self.cells)
        return f"""<mxfile host="valkey-operator hack/diagrams/generate.py">
  <diagram id="{self.name}" name="{escape(self.title)}">
    <mxGraphModel grid="0" page="0" background="#ffffff" math="0" shadow="0">
      <root>
        <mxCell id="0"/>
        <mxCell id="1" parent="0"/>
        {body}
      </root>
    </mxGraphModel>
  </diagram>
</mxfile>
"""


def _member(d, x, name, role, colors, pods):
    """One member cluster: its operator, its two CRs and its pods. pods is a
    list of rows, each a list of (label, is_primary). Returns the operator,
    the namespace group and the pod cells by label."""
    d.group(f"Kubernetes cluster <i>{name}</i> ({role})", x, 20, 520, 500, colors, icons=["k8s"])
    op = d.box("<b>valkey-operator</b><br>manages local pods only", x + 20, 65, 220, 60,
               OPERATOR, icons=["deploy"])
    d.box(f"<b>ValkeyGlobal</b> cache<br>home: east, homeEpoch: 1", x + 260, 65, 240, 60, CR,
          icons=["crd"])
    d.box(f"<b>Valkey</b> cache<br>global.member: {name}", x + 260, 140, 240, 60, CR,
          icons=["crd"])
    ns = d.group("namespace cache", x + 20, 225, 480, 275, colors, icons=["ns"])
    cells = {}
    for r, row in enumerate(pods):
        for c, (label, primary) in enumerate(row):
            style = (HOME if primary else NEUTRAL) + ("fontStyle=1;" if primary else "")
            cells[label] = d.box(label, x + 40 + c * 155, 280 + r * 115, 135, 55, style,
                                 icons=["valkey"], size=26)
    return op, ns, cells


def topology():
    d = Diagram("multi-cluster-topology", "One Valkey Cluster across two Kubernetes clusters")
    east_op, east_ns, east = _member(
        d, 20, "east", "home", HOME,
        [[("P0 primary", True), ("P1 primary", True), ("P2 primary", True)],
         [("r0 replica", False), ("r1 replica", False), ("r2 replica", False)]])
    west_op, west_ns, west = _member(
        d, 720, "west", "satellite", SATELLITE,
        [[("R0 replica", False), ("R1 replica", False), ("R2 replica", False)]])

    mesh = d.box("<b>Cilium ClusterMesh</b><br><br>pod IPs routed<br>between clusters<br><br>"
                 "clusterset.local<br>DNS names<br><br>6379 replication<br>16379 cluster bus",
                 570, 225, 120, 275, NETWORK + "fontSize=12;", icons=["cilium"], size=36,
                 place="top")
    d.edge(east_ns, mesh, style=BOTH, exit=(1, 0.5), entry=(0, 0.5))
    d.edge(mesh, west_ns, style=BOTH, exit=(1, 0.5), entry=(0, 0.5))

    for i in range(3):
        d.edge(east[f"P{i} primary"], east[f"r{i} replica"], "replicates" if i == 0 else "",
               style=DASHED + "endArrow=none;startArrow=block;startFill=1;",
               exit=(0.5, 1), entry=(0.5, 0))
    d.edge(east_op, east_ns, exit=(0.5, 1), entry=(0.25, 0))
    d.edge(west_op, west_ns, exit=(0.5, 1), entry=(0.25, 0))

    d.text("West's R0, R1 and R2 replicate east's P0, P1 and P2 across the mesh. "
           "Only the home (east) holds primaries and plans the slot space; west's "
           "operator meets east's seeds and makes its pod <i>i</i> a replica of shard "
           "<i>i</i>. Each operator reads node ownership from the announced hostname "
           "&lt;pod&gt;.&lt;member&gt;.cache-headless.cache.svc.clusterset.local, so it "
           "never forgets the other member's nodes. Each cluster holds an identical copy "
           "of the ValkeyGlobal.",
           20, 535, 1220, 60)
    return d


def failover():
    d = Diagram("multi-cluster-failover", "Region failover")
    steps = [
        ("<b>1. east is lost</b><br>West's replicas have no primaries. "
         "Valkey can't vote a failover: the majority of primaries is gone. "
         "Nothing is promoted automatically, so a partition can't create two primaries.",
         LOST, ["valkey"]),
        ("<b>2. Move the home</b><br>In west's ValkeyGlobal (and through GitOps, "
         "every copy):<br><font face=\"monospace\">home: west<br>homeEpoch: 2</font><br>"
         "The CRD refuses a home change without a higher epoch.",
         CR, ["crd", "user"]),
        ("<b>3. west promotes</b><br>Its operator checks that every shard has a local "
         "replica, sends CLUSTER FAILOVER TAKEOVER to the most up-to-date one, and records "
         "status.promotedEpoch: 2. Outside a promotion it never sends TAKEOVER.",
         SATELLITE, ["deploy"]),
        ("<b>4. east comes back</b><br>Its nodes see higher config epochs and become "
         "replicas. Its operator reads west's announced epoch (2 &gt; its spec's 1), "
         "sets SplitHome=True and acts as a satellite until its copy is updated.",
         HOME, ["deploy", "valkey"]),
    ]
    prev = None
    for i, (label, colors, icons) in enumerate(steps):
        cur = d.box(label, 20 + i * 290, 20, 260, 190, BOX + colors + "verticalAlign=top;align=left;"
                    "spacingLeft=10;spacingRight=10;", icons=icons, size=28, place="top")
        if prev:
            d.edge(prev, cur, exit=(1, 0.5), entry=(0, 0.5))
        prev = cur
    d.text("Writes east accepted that never reached a replica are lost. That is the "
           "recovery point: at most the replication lag at the time of the loss.",
           20, 225, 1130, 30)
    return d


DIAGRAMS = [topology, failover]


def drawio_binary():
    if os.environ.get("DRAWIO"):
        return os.environ["DRAWIO"]
    for name in ("drawio", "draw.io"):
        found = shutil.which(name)
        if found:
            return found
    mac = "/Applications/draw.io.app/Contents/MacOS/draw.io"
    return mac if os.path.exists(mac) else None


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--xml-only", action="store_true", help="don't export PNGs")
    args = parser.parse_args()

    OUT.mkdir(parents=True, exist_ok=True)
    sources = []
    for build in DIAGRAMS:
        d = build()
        path = OUT / f"{d.name}.drawio"
        path.write_text(d.xml())
        sources.append(path)
        print(f"wrote {path.relative_to(ROOT)}")

    if args.xml_only:
        return 0
    binary = drawio_binary()
    if not binary:
        print("draw.io not found; install the desktop app or set DRAWIO", file=sys.stderr)
        return 1
    for src in sources:
        png = src.with_suffix(".png")
        subprocess.run([binary, "--export", "--format", "png", "--scale", "2",
                        "--border", "20", "--output", str(png), str(src)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        print(f"exported {png.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
