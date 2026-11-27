def scale_ledger(spec):
    """Expand the small scale spec into a ledger with label reuse and some two-hop chains."""
    accounts = [f"acct{i}" for i in range(spec["accounts"])]
    users = {f"u{i}": {"account": accounts[0], "ip": f"198.51.100.{i % 250}", "agent": "aws-cli/2.17.1"}
             for i in range(spec["users"])}
    roles = {f"r{i}": {"account": accounts[i % len(accounts)], "path": f"/svc/team-{i % 4}/"}
             for i in range(spec["roles"])}
    creds = {f"{u}-key": {"user": u} for u in users}
    events = []
    t = 0
    calls = ["s3:ListBuckets", "ec2:DescribeInstances", "iam:GetRole", "kms:ListKeys", "sts:GetCallerIdentity"]
    for i in range(spec["sessions"]):
        cid, iss = f"c{i}", f"i{i}"
        chained = i % spec["chain_every"] == 0 and i > 0
        caller = f"c{i - 1}" if chained else f"u{i % spec['users']}-key"
        creds[cid] = {"role": f"r{i % spec['roles']}", "session": f"job-{i % spec['labels']}", "issued_by": iss}
        events.append({"id": iss, "kind": "assume_role", "caller": caller, "issues": cid, "t": t,
                       "region": "us-east-1"})
        for j in range(spec["calls_per_session"]):
            events.append({"id": f"{cid}-e{j}", "kind": "call", "credential": cid, "t": t + 1 + j,
                           "region": ["us-east-1", "eu-west-1", "ap-south-1"][j % 3], "api": calls[j % len(calls)]})
        t += spec["spacing"]
    return {"ledger": spec["scale"], "accounts": accounts, "users": users, "roles": roles, "credentials": creds,
            "events": events}
