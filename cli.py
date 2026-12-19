"""Command-line interface for the Data Loss Prevention Platform."""
import argparse
import sys

import coverage
import reports
from assets import list_assets
from db import connect, init_db
from demo_data import load_demo
from incidents import (incident_from_scan, list_incidents, overdue_incidents,
                       overdue_tasks)
from policies import list_policies
from scanner import scan_text


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Data Loss Prevention Platform (defensive, offline). "
                    "Scan only synthetic/demo text; matches are redacted.")
    parser.add_argument("--db", default=None, help="SQLite database path")
    parser.add_argument("--today", default=None,
                        help="deterministic date YYYY-MM-DD for checks")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("init-demo", help="replace data with DEMO data")
    sub.add_parser("summary", help="dashboard numbers")
    check = sub.add_parser("check", help="coverage checks per asset")
    check.add_argument("--strict", action="store_true",
                       help="exit 1 if any check fails (CI)")
    sub.add_parser("list-assets")
    sub.add_parser("list-policies")
    sub.add_parser("list-incidents")
    sub.add_parser("overdue", help="overdue incidents and tasks")
    scan = sub.add_parser("scan", help="scan synthetic/demo text")
    scan.add_argument("--text", required=True)
    scan.add_argument("--channel", default="email")
    scan.add_argument("--classification", default="internal")
    scan.add_argument("--source", default="CLI scan")
    scan.add_argument("--open-incident", action="store_true")
    report = sub.add_parser("report")
    report.add_argument("--format", default="markdown", choices=reports.FORMATS)
    args = parser.parse_args(argv)

    init_db(args.db)
    conn = connect(args.db)
    try:
        if args.command == "init-demo":
            result = load_demo(conn, today=args.today)
            print(f"DEMO data loaded: {result}")
        elif args.command == "summary":
            d = coverage.dashboard(conn, args.today)
            print(f"Overall coverage: {d['overall_score']}/100 "
                  f"({d['overall_level']})")
            print(f"Assets: {len(d['asset_scores'])} · "
                  f"enabled policies: {d['policies']['enabled_policies']} · "
                  f"channels monitored: {d['channels']['monitored']}/"
                  f"{d['channels']['total']}")
            print(f"Open incidents: {len(d['open_incidents'])} "
                  f"({len(d['open_critical'])} critical, "
                  f"{len(d['overdue_incidents'])} overdue) · "
                  f"overdue tasks: {len(d['overdue_tasks'])} · "
                  f"scans: {d['total_scans']} ({d['blocked_scans']} blocked)")
            if d["channels"]["unmonitored"]:
                print("Unmonitored channels: "
                      + ", ".join(d["channels"]["unmonitored"]))
        elif args.command == "check":
            ov = coverage.overall(conn, args.today)
            failed = 0
            for s in ov["assets"]:
                print(f"{s['asset']['name']} [{s['asset']['classification']}] "
                      f"{s['score']}/100 ({s['level']}) "
                      f"{s['passed']}/{s['total']} checks")
                for failure in s["failures"]:
                    failed += 1
                    print(f"  FAIL {failure['key']}: {failure['label']}")
            print(f"Overall: {ov['score']}/100 ({ov['level']})")
            if args.strict and failed:
                return 1
        elif args.command == "list-assets":
            scores = {s["asset"]["id"]: s
                      for s in coverage.overall(conn, args.today)["assets"]}
            for a in list_assets(conn):
                score = scores.get(a["id"], {}).get("score", "-")
                print(f"#{a['id']} {a['name']} [{a['classification']}] "
                      f"owner={a['owner'] or '-'} records={a['record_count']} "
                      f"score={score}")
        elif args.command == "list-policies":
            for p in list_policies(conn):
                state = "enabled" if p["enabled"] else "disabled"
                print(f"#{p['id']} {p['name']} [{p['pattern_type']}] "
                      f"{p['action']} severity={p['severity']} {state} "
                      f"channels={','.join(p['channels']) or 'all'}")
        elif args.command == "list-incidents":
            for i in list_incidents(conn):
                print(f"#{i['id']} [{i['severity']}/{i['status']}] "
                      f"{i['title']} channel={i['channel']} "
                      f"due={i['due_date']}")
        elif args.command == "overdue":
            for i in overdue_incidents(conn, args.today):
                print(f"INCIDENT #{i['id']} {i['title']} due {i['due_date']}")
            for t in overdue_tasks(conn, args.today):
                print(f"TASK #{t['id']} {t['title']} due {t['due_date']}")
        elif args.command == "scan":
            result = scan_text(conn, args.text, channel=args.channel,
                               classification=args.classification,
                               source_label=args.source, today=args.today)
            print(f"Verdict: {result['verdict']} · risk "
                  f"{result['risk_score']}/100 · matches "
                  f"{result['total_matches']} (suppressed "
                  f"{result['suppressed_matches']})")
            for f in result["findings"]:
                print(f"  [{f['pattern_type']}/{f['severity']}] "
                      f"{f['redacted_value']} x{f['match_count']} "
                      f"-> {f['action']} ({f['policy_name']})")
            if args.open_incident and result["findings"]:
                incident = incident_from_scan(conn, result)
                print(f"Opened incident #{incident['id']}: {incident['title']}")
        elif args.command == "report":
            print(reports.render(conn, args.format, today=args.today))
        return 0
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    finally:
        conn.close()


if __name__ == "__main__":
    sys.exit(main())
