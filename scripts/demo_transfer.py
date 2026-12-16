"""Create two fictional evidence folders for a repeatable desktop walkthrough."""
import hashlib
from pathlib import Path


def build(root: Path):
    sender, receiver = root / "Design", root / "Vendor"
    root.mkdir(exist_ok=False)
    sender.mkdir()
    receiver.mkdir()
    data = b"badge,region,internal_code\n1,West,X\n2,South,Y\n"
    approved = b"badge,region\n1,West\n2,South\n"
    sha = hashlib.sha256(data).hexdigest()
    preview = hashlib.sha256(approved).hexdigest()
    (sender / "approved.csv").write_bytes(approved)
    (sender / "staff.csv").write_bytes(data)
    (receiver / "batch.csv").write_bytes(data)
    (sender / "ticket.txt").write_text(
        "Ticket 52\nAllowed fields: badge, region\nShared login at the desk.\n", encoding="utf8")
    (sender / "dispatch.csv").write_text(
        "job,action,utc,station,local_name,sha256\n"
        f"52,preview,2026-04-03T11:55:00Z,Desk7,approved.csv,{preview}\n"
        f"52,queue,2026-04-03T12:00:00Z,Desk7,batch.csv,{sha}\n", encoding="utf8")
    (receiver / "arrival.csv").write_text(
        "job,status,received_local,filename,sha256\n"
        f"52,accepted,2026-04-03T14:00:18+02:00,batch.csv,{sha}\n", encoding="utf8")
    (receiver / "production.log").write_text(
        "2026-04-03T12:01:00Z Job 52 Automated hold: review required\n", encoding="utf8")
    return sender, receiver


if __name__ == "__main__":
    from tempfile import mkdtemp
    for path in build(Path(mkdtemp(prefix="ClueSlate-")) / "Demo"):
        print("Import separately:", path)
    print("In Assistant, choose Transfers. Look for a 42-second interval and the internal_code field.")
