#!/bin/python
import re 
from geoip import geolite2

def main():
    with open("syslog.log") as file:
        log = file.read()
    attempts = {}
    print(f"Read {len(log.splitlines())} lines")
    for entry in log.splitlines():
        if "sshd" not in entry or "Failed password" not in entry:
            continue
        attempt = re.search(r'(?<=for )([ a-zA-Z0-9]*) from ([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})', entry)
        if attempt == None:
            print("Encountered an error parsing a log entry:")
            print(entry)
            continue
        user, ip = attempt.group(1), attempt.group(2)
        if ip not in attempts.keys():
            attempts[ip] = 0
        attempts[ip] += 1
    print("COUNT\tIP ADDRESS\tCOUNTRY")
    for ip, count in attempts.items():
        if count < 10:
            continue
        print(f"{count}\t{ip}\t{geolite2.lookup(ip).country}")


if __name__ == "__main__":
    main()
