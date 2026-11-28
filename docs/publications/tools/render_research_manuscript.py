#!/usr/bin/env python3
"""Build a reproducible readable research-draft PDF from versioned Markdown.

This is a manuscript preview, not an IEEE Access or SN Computer Science
publisher template. Charts always come from the measured run JSON, never
from numbers manually typed into a figure.
"""
from __future__ import annotations

import argparse
import html
import json
import re
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import mistune
from weasyprint import HTML


def charts(report: dict, output_dir: Path) -> list[tuple[str, str]]:
    measured = report["summary_by_condition_and_policy"]
    conditions = [
        ("missing_one","One missing"),
        ("missing_three","Three missing"),
        ("schema_mismatch","Schema mismatch"),
        ("stale_timestamp","Stale timestamp"),
        ("duplicate_identity","Duplicate identity"),
    ]
    policies=[
        ("AI_naive","AI without source checks"),
        ("AI_bounds","AI numeric range checks"),
        ("AI_contract","AI source integrity"),
        ("expert_restart","Expert restart rule"),
    ]
    fig, ax = plt.subplots(figsize=(9.2, 3.4))
    import numpy as np
    x=np.arange(len(conditions))
    w=.18
    for i,(p,label) in enumerate(policies):
        values=[measured[c][p]["successful_within_budget"]/measured[c][p]["cases"]
                for c,_ in conditions]
        ax.bar(x+(i-1.5)*w,values,width=w,label=label)
    ax.set_xticks(x,[label for _,label in conditions],rotation=12,ha="right")
    ax.set_ylabel("Share resolved within budget")
    ax.set_ylim(0,1)
    ax.grid(axis="y",alpha=.2)
    ax.legend(loc="upper center",bbox_to_anchor=(.5,1.22),ncol=2,frameon=False,fontsize=8)
    fig.tight_layout()
    p1=output_dir/"fig1_within_budget_success.png"
    fig.savefig(p1,dpi=190,bbox_inches="tight")
    plt.close(fig)

    fig,ax=plt.subplots(figsize=(9.2,3.1))
    policies2=[("AI_naive","AI without source checks"),
               ("AI_bounds","AI numeric bounds"),
               ("AI_contract","AI source integrity")]
    w=.24
    for i,(p,label) in enumerate(policies2):
        v=[measured[c][p]["abstentions"]/measured[c][p]["cases"] for c,_ in conditions]
        ax.bar(x+(i-1)*w,v,width=w,label=label)
    ax.set_ylabel("Proportion abstaining")
    ax.set_ylim(0,1.05)
    ax.set_xticks(x,[label for _,label in conditions],rotation=12,ha="right")
    ax.grid(axis="y",alpha=.2)
    ax.legend(loc="upper center",bbox_to_anchor=(.5,1.18),ncol=3,frameon=False,fontsize=8)
    fig.tight_layout()
    p2=output_dir/"fig2_abstentions.png"
    fig.savefig(p2,dpi=190,bbox_inches="tight")
    plt.close(fig)
    return [
        (p1.name,"Figure 1. Within-budget oracle-confirmed remediation in five controlled telemetry conditions. Each condition comprises 39 previously observed physical episodes with three synthetic placements, not 117 independent physical trials."),
        (p2.name,"Figure 2. Abstention under known-invalid telemetry. The source-integrity gate abstains by its stated contract; the figure does not imply that its monitor-only fallback was effective."),
    ]


CSS = """
@page { size: A4; margin: 21mm 19mm 19mm 19mm; }
@page { @bottom-center { content: counter(page); font-size: 8pt; color: #666; } }
body { font-family: "Liberation Serif", Georgia, serif; color: #151b20;
       line-height: 1.34; font-size: 10.3pt; }
h1 {font-size: 19pt; line-height:1.15; text-align:center; margin: 0 0 12pt;}
h2 {font-size: 11.7pt; text-transform:uppercase; border-bottom: .6pt solid #aeb7c1;
    padding-bottom:4pt; margin: 19pt 0 8pt; break-after:avoid;}
h3 {font-size: 10.4pt; margin: 14pt 0 6pt; break-after:avoid;}
p { margin: 0 0 8pt; text-align:justify; orphans:3; widows:3; }
strong { font-weight:bold; }
table { width:100%; border-collapse:collapse; margin: 10pt auto 14pt;
        font-family:"Liberation Sans",Arial,sans-serif; font-size:7.25pt;
        table-layout: fixed; word-break: normal; }
thead { background: #edf1f5; }
th { font-weight:600; }
td,th { border-bottom:.5pt solid #bfc9d2; padding: 5pt 3.2pt; overflow-wrap:anywhere;
        vertical-align:top; }
tr { break-inside:avoid; }
ul,ol { margin:7pt 0 10pt; padding-left: 21pt; }
li { padding-bottom:3pt; }
a { color:#20567a; text-decoration: none; overflow-wrap:anywhere; }
figure { break-inside:avoid; margin: 15pt 0; text-align:center; }
figure img { max-width:98%; height:auto; }
figcaption { text-align:left; color:#4f5a64; font-size:8pt; line-height:1.25; }
code { font-family:"Liberation Mono",monospace; font-size:8pt; white-space:normal; }
blockquote { border-left:2pt solid #bdcad3; margin-left:0; padding-left:12pt; }
hr { border:0; border-top:1px solid #bbc7d1; }
.meta { font-family:"Liberation Sans",Arial,sans-serif; color:#5b626b; font-size:8.2pt; }
footer {font-size:8pt;}
"""


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--markdown",type=Path,required=True)
    parser.add_argument("--report",type=Path,required=True)
    parser.add_argument("--out",type=Path,required=True)
    args=parser.parse_args()
    if args.out.exists():
        raise FileExistsError("Refuse to silently overwrite an existing manuscript PDF")
    if not args.markdown.is_file() or not args.report.is_file():
        raise FileNotFoundError("Required versioned manuscript or measured report missing")
    d=json.loads(args.report.read_text())
    assert d["schema"]=="predict-shield/telemetry-reliability-experiment/1"
    assert d["source_sample"]["complete_test_episodes"]==39
    assert d["source_sample"]["naturally_incomplete_test_episodes"]==21
    args.out.parent.mkdir(parents=True,exist_ok=True)
    figures=charts(d,args.out.parent)
    raw=args.markdown.read_text(encoding="utf-8")
    # The underlying markdown includes one display equation; render it as a
    # prose-equivalent expression for broad PDF compatibility, with no change
    # to the experiment's defined endpoint.
    raw=re.sub(r"\\\[\s*S = .*?\\\]", "Success = I(oracle-confirmed resolution) x I(failures within budget) x I(action authorized).",
               raw,flags=re.S)
    # Insert figures before the numeric results. Markdown renderer preserves
    # ordinary HTML figure tags and WeasyPrint resolves local PNG files.
    rendered_figs="\n\n".join(
        f'<figure><img src="{html.escape(filename)}" alt="{html.escape(caption)}">'
        f'<figcaption>{html.escape(caption)}</figcaption></figure>'
        for filename,caption in figures
    )
    raw=raw.replace("## V. Results", "## V. Results\n\n"+rendered_figs,1)
    md=mistune.create_markdown(escape=False, plugins=["table","strikethrough","url"])
    body=md(raw)
    document=f'<!doctype html><html lang="en"><head><meta charset="utf-8"><style>{CSS}</style></head><body>{body}</body></html>'
    HTML(string=document,base_url=args.out.parent.as_uri()+"/").write_pdf(str(args.out))
    if args.out.stat().st_size < 20000:
        raise RuntimeError("PDF too small, likely a rendering error")
    print("PAPER8_PDF",str(args.out),"bytes",args.out.stat().st_size)


if __name__=="__main__":
    main()
