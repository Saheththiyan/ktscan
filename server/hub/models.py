"""Reports and who may see them."""
import hashlib
import json
import secrets
from base64 import b64decode

from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import models, transaction

from ktscan import report as shared
from ktscan.db import CONFIDENCE, STATUS
from ktscan.scoring import SEVERITIES

# What the desktop app exports for each issue. Everything but the screenshot, which is large.
ISSUE_FIELDS = ("kind", "title", "category", "url", "param", "evidence", "confidence", "cwe", "fix", "vector", "score",
                "severity", "source")
UNFINISHED = ("running", "stopped", "failed")  # these scans may have missed issues
MAX_DEPTH = 20  # folders inside each other; the page that shows them cannot go much deeper
# What Report.load raises for anything that is not a report.
NOT_A_REPORT = (KeyError, IndexError, TypeError, ValueError, AttributeError, RecursionError, ValidationError)


class Report(models.Model):
    # Accounts are disabled, never deleted, so that nobody's reports disappear with them.
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, models.PROTECT, related_name="reports")
    uid = models.UUIDField(null=True, blank=True)  # the desktop's name for the scan; old exports have none
    folder = models.JSONField(default=list, blank=True)  # folder names from the top down, as on the desktop
    url = models.TextField()
    started = models.CharField(max_length=40)  # as the desktop app wrote it, in that computer's own time
    status = models.CharField(max_length=20, blank=True, choices=list(STATUS.items()))
    coverage = models.JSONField(null=True, blank=True)
    technologies = models.JSONField(default=list, blank=True)
    pages = models.JSONField(default=list, blank=True)

    class Meta:
        ordering = ["-started", "-id"]
        # For each person, so that nobody can replace the report of someone else by sending its uid.
        constraints = [models.UniqueConstraint(fields=["owner", "uid"], name="one_report_per_scan")]

    @property
    def unfinished(self):
        return self.status in UNFINISHED

    @property
    def scan(self):
        """This report as the functions in ktscan.report want it."""
        return {"uid": self.uid, "url": self.url, "authorised_at": self.started, "status": self.status,
                "coverage": json.dumps(self.coverage) if self.coverage else ""}

    @classmethod
    def visible_to(cls, user):
        """The only way pages may look up reports: administrators see all of them, members their own."""
        return cls.objects.all() if user.is_staff else cls.objects.filter(owner=user)

    @classmethod
    def load(cls, owner, data, folder=None):
        """Save a report from the desktop app's JSON export. If this person already has a report of the same scan, it is
        updated and keeps its statuses and notes, and its folder if none is given. Raises one of NOT_A_REPORT."""
        report = cls(owner=owner, uid=data.get("uid"), folder=folder or [], url=data["target"], started=data["started"],
                     status=data["status"], coverage=data["coverage"], technologies=data["technologies"],
                     pages=data["pages"])
        report.clean_fields()
        if not (isinstance(report.folder, list) and len(report.folder) <= MAX_DEPTH
                and all(isinstance(name, str) and name for name in report.folder)):
            raise ValidationError(f"The folder must be a list of at most {MAX_DEPTH} names.")
        issues = {}
        for item in data["issues"]:
            image = b64decode(item.get("screenshot", ""), validate=True)
            if image and not image.startswith(b"\x89PNG\r\n\x1a\n"):
                raise ValidationError("A screenshot is not a PNG image.")
            issue = Issue(report=report, screenshot=image or None, **{name: item[name] for name in ISSUE_FIELDS})
            issue.full_clean(exclude=["report"])
            if not 0 <= issue.score <= 10:  # also false for NaN
                raise ValidationError("A score is not between 0 and 10.")
            if issue.place in issues:
                raise ValidationError("The same issue is listed twice.")
            issues[issue.place] = issue
        # Fails here, and not each time someone opens the report, if a part of it has the wrong shape.
        shared.to_html(report.scan, [{"id": None} | {name: getattr(issue, name) for name in ISSUE_FIELDS}
                                     for issue in issues.values()], report.technologies, report.pages)
        with transaction.atomic():
            old = cls.objects.filter(owner=owner, uid=report.uid).first() if report.uid else None
            before = {issue.place: issue.pk for issue in old.issues.only(*PLACE)} if old else {}
            if old:
                report.pk = old.pk
                report.folder = old.folder if folder is None else report.folder
            marks = report._earlier_marks()
            for place, issue in issues.items():
                issue.pk = before.pop(place, None)
                if not issue.pk and place in marks:
                    issue.continue_from(marks[place])
            report.save()
            Issue.objects.filter(pk__in=before.values()).delete()  # those that the scan no longer has
            # An issue that is already here keeps its status and notes, as these are not among the updated fields.
            Issue.objects.bulk_create(issues.values(), batch_size=50, update_conflicts=True, unique_fields=["pk"],
                                      update_fields=[*ISSUE_FIELDS, "screenshot"])
        return report

    def _earlier_marks(self):
        """Each issue that this person's earlier scans of the same site found, as the latest of them has it."""
        found = Issue.objects.filter(report__owner=self.owner, report__url=self.url, report__started__lte=self.started)
        return {issue.place: issue for issue in found.exclude(report=self.pk).defer("screenshot").order_by(
            "report__started", "report")}


PLACE = ("kind", "url", "param")  # together these name an issue, in one scan and in the next


class Issue(models.Model):
    class State(models.TextChoices):
        OPEN = "open", "Open"
        FIXED = "fixed", "Fixed"
        ACCEPTED = "accepted", "Accepted risk"
        FALSE_POSITIVE = "false-positive", "False positive"

    report = models.ForeignKey(Report, models.CASCADE, related_name="issues")
    kind, title, category = models.TextField(), models.TextField(), models.TextField()
    url, param, evidence = models.TextField(), models.TextField(blank=True), models.TextField(blank=True)
    confidence = models.TextField(choices=[(name, name) for name in CONFIDENCE])
    cwe, fix, vector = models.TextField(blank=True), models.TextField(blank=True), models.TextField(blank=True)
    score = models.FloatField()
    severity = models.TextField(choices=[(name, name) for name in SEVERITIES])
    source = models.TextField()
    screenshot = models.BinaryField(null=True, blank=True)
    # Written here, not on the desktop.
    state = models.CharField("status", max_length=20, choices=State.choices, default=State.OPEN)
    note = models.TextField("notes", blank=True, max_length=10_000)

    class Meta:
        ordering = ["-score", "title", "url"]

    @property
    def place(self):
        return self.kind, self.url, self.param

    @property
    def _example(self):
        """The evidence without the pages it was seen on (see each_page), because these differ from scan to scan."""
        if not self.evidence.startswith("Seen on "):
            return self.evidence
        text = self.evidence.partition("\n")[2]
        return text.rpartition("\n\nPages:\n")[0] or text

    def continue_from(self, before):
        """Take over what was decided about this issue in an earlier scan, unless it may no longer be right."""
        if before.state not in (self.State.ACCEPTED, self.State.FALSE_POSITIVE):
            return
        self.note = before.note
        # A false positive is hidden, so it must not hide something new that was found in the same place.
        changed = before.state == self.State.FALSE_POSITIVE and self._example != before._example
        if self.score <= before.score and not changed:
            self.state = before.state


class Token(models.Model):
    """Lets one person's desktop app upload reports. Only its hash is kept, so a stolen database gives no access."""
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, models.CASCADE, related_name="tokens")
    name = models.CharField(max_length=60)
    digest = models.CharField(max_length=64, unique=True)
    created = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created"]

    @classmethod
    def issue(cls, owner, name):
        """Return the token itself, which cannot be shown again."""
        secret = "ktscan_" + secrets.token_urlsafe(32)
        cls.objects.create(owner=owner, name=name, digest=cls.hash(secret))
        return secret

    @staticmethod
    def hash(secret):
        return hashlib.sha256(secret.encode()).hexdigest()

    @classmethod
    def sent_with(cls, request):
        """The token in the request's Authorization header, or None. Those of disabled accounts do not work."""
        scheme, _, secret = request.headers.get("Authorization", "").partition(" ")
        return cls.objects.select_related("owner").filter(
            digest=cls.hash(secret), owner__is_active=True).first() if scheme == "Bearer" else None
