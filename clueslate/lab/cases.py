"""Fictional exercise material. Byte strings here are the actual lab exhibits."""
from dataclasses import dataclass
from hashlib import sha256
from random import Random


@dataclass(frozen=True)
class Exhibit:
    filename: str
    origin: str
    data: bytes

    @property
    def digest(self):
        return sha256(self.data).hexdigest()


def record(filename, origin, body):
    return Exhibit(filename, origin, body.encode("utf-8"))


@dataclass(frozen=True)
class Alternative:
    choice: int
    cite: str
    explanation: str


@dataclass(frozen=True)
class Question:
    prompt: str
    choices: tuple[str, str, str]
    correct: int
    cite: str  # letter of the primary exhibit
    hints: tuple[str, str]
    reason: str
    alternative: Alternative


@dataclass(frozen=True)
class Lab:
    key: str
    name: str
    skill: str
    level: str
    minutes: int
    brief: str
    files: tuple[Exhibit, ...]
    questions: tuple[Question, ...]
    takeaway: str


Q = Question
draft = "HEADLINER   /   West Atrium\nDoors 18:00   •   Stage 19:30\n"
final = draft.replace("West", "East")
noise = Random(162).randbytes(65536)
wide = "bib,alias,emergency_phone\n11,North,555-0101\n12,Sun,555-0102\n"
short = "bib,alias\n11,North\n12,Sun\n"
mix = "cue,track\n01,Canopy\n02,Smoke Signal\n"
other = mix.replace("Canopy", "Lantern")


def digest(text):
    return sha256(text.encode("utf-8")).hexdigest()


LABS = (
    Lab("poster", "The wrong door", "File fingerprints", "Beginner", 5,
        "Fans went to the wrong entrance. Compare the two poster drafts with the file recovered from the venue screen.",
        (
            record("draft.txt", "Design desk", draft),
            record("approved.txt", "Design desk", final),
            record("screen.txt", "Venue display", draft),
            record("session.log", "Venue console",
                   "17:02  session opened    account=events\n17:04  screen.txt loaded\n"
                   "Account type: shared by all stage crew.\nNo individual sign-in collected."),
        ), (
            Q("Which entrance did the approved poster specify?", ("West Atrium", "East Atrium", "No entrance"), 1, "B",
              ("Read the design desk's final copy.", "Look for the location on the first line of the approved file."),
              "The approved design says East Atrium. The screen can show a different version.",
              Alternative(0, "C",
                          "The screen says West Atrium. It shows what fans saw. Only the approved copy records the design desk's final choice.")),
            Q("Which design file has the same bytes as screen.txt? Cite the matching design file.",
              ("draft.txt", "approved.txt", "Neither design file"), 0, "A",
              ("Compare the SHA-256 fingerprints. Names can change.", "Use Compare files with the screen and each design in turn."),
              "The full hashes of the draft and the screen copy match. The approved copy has a different entrance.",
              Alternative(1, "B",
                          "The approved poster has the same show and times as the screen. Compare the entrance line. East replaces West, so the bytes differ.")),
            Q("What can the matching fingerprints establish? Cite the display file.",
              ("The designer uploaded it", "The screen was the original", "The contents match at collection"), 2, "C",
              ("Imagine two people downloading the same file independently.", "A digest describes bytes. Which option requires no claim about who or when?"),
              "Matching SHA-256 values strongly support identical bytes. They cannot determine transfer direction.",
              Alternative(0, "D",
                          "The console logged a file load at 17:04. That connects a session to the display, but the shared account leaves the operator unidentified.")),
            Q("Can the console identify the person who loaded the poster?",
              ("Yes, the designer", "No, the account was shared", "Yes, the first guest"), 1, "D",
              ("Identify the type of account used.", "Check whether the console recorded an individual sign-in."),
              "The console logged a shared account. Identifying a person requires independent session evidence.",
              Alternative(0, "A",
                          "The displayed draft came from the design desk. Anyone with a copy could have loaded it. The file's origin cannot identify the operator.")),
        ), "File identity, transfer direction and personal identity are three different questions."),
    Lab("relay", "Midnight relay", "UTC and event order", "Beginner", 8,
        "A campus radio show crossed midnight. Reconstruct the handoff for episode 83. The logs use three different clocks.",
        (
            record("studio.log", "Studio • UTC−05", "2026-03-02 18:58:40 -05:00   episode=83   queued\n"
                   "2026-03-02 19:05:00 -05:00   episode=84   queued"),
            record("relay.log", "Relay • UTC+01", "2026-03-03 00:59:20 +01:00   episode=83   received\n"
                   "2026-03-03 01:05:16 +01:00   episode=84   received"),
            record("broadcast.log", "Broadcast server • UTC",
                   "2026-03-03 00:00:05 Z   episode=83   play started\n2026-03-03 00:02:00 Z   episode=83   play ended"),
            record("booth-note.txt", "Unverified handwritten note",
                   "Episode 83: file opened at 00:04.\nNo date or time zone on this note."),
        ), (
            Q("When did the studio queue episode 83 in UTC?", ("Mar 2 at 13:58:40", "Mar 3 at 00:58:40", "Mar 2 at 23:58:40"), 2, "A",
              ("Convert the negative offset by adding hours.", "Add five hours to the local time for episode 83, then check the date."),
              "18:58:40 at UTC−05 is 23:58:40 UTC on March 2.",
              Alternative(0, "A",
                          "Subtracting five hours from 18:58:40 gives 13:58:40. The minus sign says the studio clock is already five hours behind UTC. Add five hours to recover UTC.")),
            Q("When did the relay receive it in UTC?", ("Mar 2 at 23:59:20", "Mar 3 at 00:59:20", "Mar 3 at 01:59:20"), 0, "B",
              ("The relay clock is ahead of UTC.", "Subtract one hour. Does that cross midnight?"),
              "The relay's March 3 timestamp becomes 23:59:20 on March 2 UTC.",
              Alternative(1, "B",
                          "The relay really does show March 3 at 00:59:20. The +01:00 suffix puts that reading one hour ahead of UTC, across the date boundary.")),
            Q("How long after receipt did playback start? Cite the playback record.", ("40 seconds", "45 seconds", "85 seconds"), 1, "C",
              ("Measure from receipt, not from queueing.", "Count seconds up to midnight, then add the seconds after midnight."),
              "Receipt was at 23:59:20 UTC. Playback began at 00:00:05 UTC. That is 40 + 5 seconds.",
              Alternative(2, "A",
                          "From the studio queue at 23:58:40 UTC to playback is exactly 85 seconds. That includes the 40 seconds before the relay received the file.")),
            Q("Which event cannot be reliably placed on the UTC timeline?", ("The queue", "The receipt", "The booth opening"), 2, "D",
              ("Check which clock is undocumented.", "A time without a date and time zone may fit more than one sequence."),
              "The note lacks both a calendar date and an offset. It should stay outside the verified sequence.",
              Alternative(1, "B",
                          "The receipt appears to fall on a different day from the queue. Its explicit +01:00 offset resolves the date change. The booth note lacks that information.")),
        ), "Normalize offsets before sorting. Record missing clock information explicitly."),
    Lab("bib", "The extra column", "Disclosure and policy", "Intermediate", 10,
        "A charity race printer put job 68 on hold. Determine what reached the vendor, what the policy allowed and what remains unknown.",
        (
            record("ticket.txt", "Race director", "Ticket 68\nAllowed fields: bib, alias\nEmergency numbers stay with the race team."),
            record("preview.csv", "Preview station", short),
            record("team.csv", "Race operations", wide),
            record("intake.csv", "Vendor server", "job,status,utc,filename,sha256\n"
                   f"68,accepted,2026-05-01T10:02:00Z,final.csv,{digest(wide)}\n"
                   f"67,accepted,2026-05-01T09:18:00Z,older.csv,{digest(short)}"),
            record("audit.log", "Vendor printer", "10:02:32Z  Job 68  Automated hold: extra column\n"
                   "10:04:00Z  Audit export ends. Print history absent."),
        ), (
            Q("Which fields were approved for the vendor?", ("Bib and alias", "Bib and phone", "All three fields"), 0, "A",
              ("Look for an explicit permission list.", "Compare the ticket with the header names."),
              "The race director permitted only bib and alias. The existence of a column does not authorize sharing it.",
              Alternative(2, "C",
                          "The race team kept all three columns in its own file. An internal working copy shows what the team had, while the ticket sets what the vendor could receive.")),
            Q("Which local file matches the vendor's job 68? Cite the vendor record.", ("preview.csv", "team.csv", "No match"), 1, "D",
              ("A renamed file can retain its original hash.", "Compare the first intake row with the SHA-256 of each local CSV. Ignore job 67."),
              "The job 68 intake digest is the hash of team.csv. Job 67 is a distracting match to the preview.",
              Alternative(0, "D",
                          "The preview hash really does appear in the vendor log. Read the job ID on that row. It belongs to job 67, while job 68 matches the team export.")),
            Q("How many rows in the matched export contain a populated extra field?", ("None", "One", "Two"), 2, "C",
              ("Compare the header with the approved field list.", "Exclude the header and count rows with a value in the unauthorized column."),
              "Both data rows contain a fictional emergency phone number beyond the approved fields.",
              Alternative(0, "B",
                          "The preview contains no phone numbers. Its hash belongs to the earlier job. Count populated cells in the file that matches job 68.")),
            Q("Which conclusion does the printer audit support?", ("Copies were destroyed", "A hold was logged, later use is unknown", "A person printed it"), 1, "E",
              ("Check which events the printer recorded.", "Does the audit give a date for the hold or show what happened afterward?"),
              "The printer logged a hold but gave no date. If both events occurred on the same UTC date, "
              "the hold followed acceptance by 32 seconds. The records do not establish whether anyone printed or deleted the file.",
              Alternative(2, "D",
                          "The vendor accepted the file. Acceptance records arrival at the server. A completed print job would need a separate event in the missing print history.")),
        ), "Evidence of arrival, access, printing and deletion must be assessed separately."),
    Lab("noise", "Static on air", "Testing a false alarm", "Advanced", 12,
        "An audio lab flagged a random-looking binary after repeated sign-in failures. Decide which claims survive a comparison with the lab records.",
        (
            Exhibit("noise.bin", "Audio booth • 64 KiB sample", noise),
            record("scan.txt", "Heuristic scanner",
                   "noise.bin   HIGH ENTROPY\nRandom-looking bytes. Possible compression, encryption or test data.\nExecution status unknown."),
            record("reference.txt", "Audio lab calibration sheet", "Approved calibration sample: noise.bin\n"
                   f"Expected SHA-256: {sha256(noise).hexdigest()}\nUse: noise floor calibration.\nApproval signature unavailable."),
            record("signin.log", "Booth terminal", "09:02:00Z  studio   failed\n09:02:05Z  studio   failed\n"
                   "09:02:10Z  studio   failed\n09:03:12Z  studio   success\nAccount shared. No process log attached."),
            record("runbook.txt", "Maintenance guide", "Daily sound check at 09:00 UTC.\nRecompute the sample hash and check an independently maintained master copy."),
        ), (
            Q("Which property triggered the binary alert?", ("A process launch", "Low disk space", "High entropy"), 2, "B",
              ("Separate the observation from possible causes.", "The first scan line names the triggering property."),
              "High entropy reflects a broadly distributed byte pattern. It does not classify intent or prove execution.",
              Alternative(0, "D",
                          "A successful sign-in followed three failures. The sign-in log contains no process launch, and the scanner flags a property of the bytes.")),
            Q("What does the sample comparison support? Cite the expected fingerprint.", ("A calibration sample is plausible", "The file is proven harmless", "The digests differ"), 0, "C",
              ("Compare the binary hash with the expected value inside the reference.", "The reference itself has a file hash. Use the digest written in its text."),
              "The binary matches the reference value. The sheet's provenance needs independent verification.",
              Alternative(1, "C",
                          "The sheet calls the sample approved and its digest matches. With no approval signature, the sheet itself still needs an independent check.")),
            Q("Do the sign-ins show who executed noise.bin?", ("The studio manager", "No execution or individual is recorded", "The third failed user"), 1, "D",
              ("What type of event is recorded here?", "Look for a process event or a named person, separate from account status."),
              "Three failures followed by success do not link a shared account to a file launch.",
              Alternative(2, "D",
                          "A success follows the third failure, but both entries name a shared account. Neither links a person to a process that ran the file.")),
            Q("What follow-up would best test the calibration explanation?", ("Count failures again", "Trust the file extension", "Check a separate trusted master"), 2, "E",
              ("Seek evidence independent of this booth.", "Look for the maintenance instruction about a second source."),
              "Comparing with a separately controlled copy tests the reference itself. A repeated local scan cannot do that.",
              Alternative(0, "D",
                          "Repeated failures make the session worth investigating. Counting them again cannot tell you whether the booth's sample matches a trusted calibration copy.")),
        ), "Treat an alert as a question. Look for a benign explanation and a way to test it."),
    Lab("encore", "The missing encore", "Conflicting evidence", "Capstone", 15,
        "A live show played an unexpected opening track. Can you connect job 307 to the accepted set list and prove who changed it?",
        (
            record("rehearsal.csv", "Studio", mix),
            record("stage.csv", "Stage desk", other),
            record("queue.csv", "Shared console", "job,action,utc,station,sha256\n"
                   f"307,queue,2026-10-04T21:01:00Z,S9,{digest(mix)}\n"
                   f"308,queue,2026-10-04T21:09:00Z,S9,{digest(other)}"),
            record("gateway.csv", "Venue gateway", "job,status,received_local,sha256\n"
                   f"307,accepted,2026-10-04T17:02:30-04:00,{digest(other)}\n"
                   f"308,rejected,2026-10-04T17:10:30-04:00,{digest(other)}"),
            record("receipt.txt", "Independent receipt", "Venue | job 307 | Received 2026-10-04 21:03:10 UTC\nNo digest in receipt."),
            record("handoff.log", "Duty manager", "21:00 UTC  Console S9 shared by two crews.\n"
                   "21:11 UTC  Audit export complete. Revision history and individual session records not supplied."),
        ), (
            Q("Which local file matches job 307 at submission? Cite the queue.", ("stage.csv", "rehearsal.csv", "Neither"), 1, "C",
              ("Focus on the outgoing record for one job.", "Compare the digest in row 307 with the two file fingerprints."),
              "The outgoing digest for job 307 matches rehearsal.csv. Job 308 is a separate attempt.",
              Alternative(0, "D",
                          "The gateway accepted the stage file's digest for job 307. That is the receiving end. The earlier queue recorded a different digest for the same job.")),
            Q("Can the accepted file be linked as an unchanged copy of the queued file? Cite intake.", ("Yes, same job number", "Yes, the times are close", "No, the fingerprints differ"), 2, "D",
              ("Read the received hash before looking at timing.", "Match the accepted digest to the local files. Compare with the queue for the same job."),
              "The accepted digest matches stage.csv. Neither file identity nor a continuous unchanged handoff follows from a shared job number.",
              Alternative(0, "E",
                          "The independent receipt confirms job 307 arrived. It contains no digest, so it cannot settle the conflict between the outgoing and incoming hashes.")),
            Q("How far apart are the gateway and receipt times for job 307? Cite the receipt.", ("40 seconds", "90 seconds", "4 hours"), 0, "E",
              ("Convert the gateway time with its negative offset.", "Add four hours to the gateway time, then compare the seconds across the minute boundary."),
              "17:02:30 at UTC−04 becomes 21:02:30 UTC. The receipt says 21:03:10, a 40-second discrepancy.",
              Alternative(1, "C",
                          "The queue time of 21:01:00 UTC is exactly 90 seconds before gateway acceptance. That interval begins at submission. The question asks about the later receipt.")),
            Q("Which final assessment is defensible? Cite the handoff record.", ("A crew member swapped it on purpose", "Versions differ. The person is unknown", "Job 308 explains everything"), 1, "F",
              ("Ask what a shared console can establish.", "Look for evidence linking a revision to a particular session."),
              "A digest conflict is real, but the shared session and missing revision history prevent attribution. Request version and session audits.",
              Alternative(2, "D",
                          "Job 308 carries the same digest as the file accepted for 307. The gateway rejected 308 eight minutes later, so that event cannot explain the earlier discrepancy.")),
        ), "Report the conflict precisely. An unexplained change cannot identify who made it or why."),
)
