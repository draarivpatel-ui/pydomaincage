"""HTTP Host header and protected-domain example."""
from pydomaincage import assess_threat, audit_host_header


def main() -> None:
    good = audit_host_header("www.python.org:443")
    print("host_ok=" + str(good.ok).lower())
    print("host=" + str(good.normalized_host))
    print("port=" + str(good.port))

    bad = audit_host_header("www.python.org:080")
    print("bad_host_ok=" + str(bad.ok).lower())
    print("bad_host_codes=" + ",".join(finding.code for finding in bad.findings))

    assessment = assess_threat("login.paypal.com.attacker.tld", ["paypal.com"])
    print("threat=" + str(assessment.suspicious).lower())
    print("threat_kinds=" + ",".join(match.kind for match in assessment.matches))


if __name__ == "__main__":
    main()
