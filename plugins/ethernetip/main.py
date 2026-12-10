import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from modules.discovery import Discovery, Identity
from modules.cip_security import CIPSecurityEvidence
from modules.fuzz_tests import FuzzTestRunner
from modules.live_tests import LiveTestRunner, SelectedTestRunner, coverage_matrix
from modules.policy import SecurityProfile
from modules.security import SecurityAssessment
from modules.write_simulation import run_write_simulation
from modules.write_tests import WriteDenialRunner
from reports.report import ReportGenerator


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="EtherNet/IP Security Framework")
    parser.add_argument('command', nargs='?', default='gui', choices=('gui', 'discover', 'assess', 'coverage', 'test', 'fuzz', 'selected', 'simulate-write', 'write-test'))
    parser.add_argument('target', nargs='?', help='Target IP')
    parser.add_argument('--authorized', action='store_true', help='Attest authorization and an approved maintenance window')
    parser.add_argument('--fuzz-authorized', action='store_true', help='Separately attest authorization for active fuzz testing')
    parser.add_argument('--write-authorized', action='store_true', help='Separately approve same-value Identity write-denial checks')
    parser.add_argument('--isolated-lab', action='store_true', help='Attest isolated bench with no connected process or outputs')
    parser.add_argument('--operator', help='Operator name and scope/ticket reference')
    parser.add_argument('--timeout', type=float, default=3.0, help='Total request deadline, 0.2 to 5 seconds')
    parser.add_argument('--output', help='PDF or JSON report path')
    parser.add_argument('--case', action='append', help='Executable test ID; repeat for multiple cases')
    parser.add_argument('--profile', help='Optional approved read-access policy JSON (test or selected only)')
    parser.add_argument('--cip-security-evidence', help='Offline CIP Security/certificate evidence JSON')
    args = parser.parse_args(argv)
    if (args.write_authorized or args.isolated_lab) and args.command != 'write-test':
        parser.error('--write-authorized and --isolated-lab are available only for write-test')
    if args.case is not None and args.command not in ('test', 'fuzz', 'selected'):
        parser.error('--case is available only for test, fuzz or selected')
    if args.output and Path(args.output).suffix.lower() not in ('.pdf', '.json'):
        parser.error('--output must use a .pdf or .json extension')
    if args.profile and args.command not in ('test', 'selected'):
        parser.error('--profile is available only for test or selected')
    if args.cip_security_evidence and args.command not in ('discover', 'test', 'fuzz', 'selected', 'write-test'):
        parser.error('--cip-security-evidence is available only for live/discovery report commands')
    if args.command == 'simulate-write':
        if args.target or args.authorized or args.fuzz_authorized or args.operator or args.profile:
            parser.error('simulate-write is offline and does not accept a target or live authorization')
        simulation = run_write_simulation()
        if args.output:
            try:
                ReportGenerator().save_write_simulation(args.output, simulation)
            except (OSError, ValueError) as exc:
                print(str(exc), file=sys.stderr)
                return 1
        print(json.dumps(simulation, indent=2))
        return 0
    if args.command == 'gui':
        from ui import launch
        launch()
        return 0
    if args.command == 'assess':
        print(json.dumps(SecurityAssessment().catalog(), indent=2))
        return 0
    if args.command == 'coverage':
        print(json.dumps(coverage_matrix(), indent=2))
        return 0
    if not args.target or not args.authorized or not args.operator or not args.operator.strip():
        parser.error(f'{args.command} requires a target, --authorized and --operator with a scope reference')
    if args.command == 'fuzz' and not args.fuzz_authorized:
        parser.error('fuzz also requires --fuzz-authorized')
    if args.command == 'write-test' and not (args.write_authorized and args.isolated_lab):
        parser.error('write-test also requires --write-authorized and --isolated-lab')
    profile = None
    if args.profile:
        try:
            profile = SecurityProfile.load(args.profile)
            profile.validate_target(args.target)
        except (OSError, ValueError) as exc:
            parser.error(f'Invalid read-access policy: {exc}')
    cip_security = None
    if args.cip_security_evidence:
        try:
            cip_security = CIPSecurityEvidence.load(args.cip_security_evidence)
            cip_security.validate_target(args.target)
        except (OSError, ValueError) as exc:
            parser.error(str(exc))
    if args.command in ('test', 'fuzz', 'selected', 'write-test'):
        try:
            if args.command == 'write-test':
                run = WriteDenialRunner(args.timeout).run(
                    args.target, args.operator, args.authorized,
                    write_authorized=args.write_authorized, isolated_lab=args.isolated_lab)
            elif args.command == 'fuzz':
                run = FuzzTestRunner(args.timeout).run(args.target, args.operator, args.authorized,
                                                       fuzz_authorized=args.fuzz_authorized,
                                                       case_ids=tuple(args.case) if args.case else None)
            elif args.command == 'selected':
                if not args.case:
                    parser.error('selected requires at least one --case')
                run = SelectedTestRunner(args.timeout).run(args.target, args.operator, args.authorized,
                                                           tuple(args.case), fuzz_authorized=args.fuzz_authorized)
            else:
                run = LiveTestRunner(args.timeout).run(args.target, args.operator, args.authorized,
                                                       case_ids=tuple(args.case) if args.case else None)
            identities = [Identity(**item) for item in run['identities']]
            report = ReportGenerator().build(args.target, args.operator, True, 'live', run['outcome'],
                                             identities, SecurityAssessment(), run['started_at_utc'], live_run=run,
                                             profile=profile, cip_security=cip_security)
            if args.output:
                ReportGenerator().save(args.output, report)
            print(json.dumps(report, indent=2))
            return 0 if run['outcome'] == 'completed' else 1
        except (OSError, ValueError) as exc:
            print(str(exc), file=sys.stderr)
            return 1
    observed_at = datetime.now(timezone.utc).isoformat()
    identities = []
    code = 0
    try:
        identities = Discovery().discover(args.target, args.timeout)
        outcome = 'Identity response received.' if identities else 'No identity items; inconclusive.'
    except (OSError, ValueError) as exc:
        outcome = f'Probe failed; inconclusive: {exc}'
        print(outcome, file=sys.stderr)
        code = 1
    completed_at = datetime.now(timezone.utc).isoformat()
    try:
        generator = ReportGenerator()
        report = generator.build(args.target, args.operator, True, 'live', outcome,
                                 identities, SecurityAssessment(), observed_at, completed_at=completed_at,
                                 cip_security=cip_security)
        if args.output:
            generator.save(args.output, report)
        print(json.dumps(report, indent=2))
    except (OSError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return code

if __name__ == '__main__':
    raise SystemExit(main())
