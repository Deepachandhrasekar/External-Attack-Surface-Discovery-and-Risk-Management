import dns.resolver


def dns_enum(target):
    records = {}
    for rtype in ['A', 'MX', 'NS', 'TXT']:
        try:
            records[rtype] = [str(r) for r in dns.resolver.resolve(target, rtype)]
        except:
            records[rtype] = []
    return records