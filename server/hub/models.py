"""Reports and who may see them."""
import hashlib
import json
import secrets
from base64 import b64decode
from datetime import timedelta

from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import models, transaction
from django.utils import timezone

from ktscan import report as shared
from ktscan.db import CONFIDENCE, STATUS, still_hidden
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
        updated and keeps its notes and hidden issues, and its folder if none is given. What the desktop app leaves out
        is hidden here too. Raises one of NOT_A_REPORT."""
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
            issue = Issue(report=report, screenshot=image or None, hidden=item.get("hidden", False),
                          **{name: item[name] for name in ISSUE_FIELDS})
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
            earlier = report._earlier_issues()
            for place, issue in issues.items():
                issue.pk = before.pop(place, None)
                if not issue.pk and place in earlier:
                    issue.continue_from(earlier[place])
            report.save()
            Issue.objects.filter(pk__in=before.values()).delete()  # those that the scan no longer has
            # An issue that is already here keeps its notes and stays hidden, as these are not among the updated fields.
            Issue.objects.bulk_create(issues.values(), batch_size=50, update_conflicts=True, unique_fields=["pk"],
                                      update_fields=[*ISSUE_FIELDS, "screenshot"])
            report.issues.filter(pk__in=[issue.pk for issue in issues.values() if issue.hidden]).update(hidden=True)
        return report

    def _earlier_issues(self):
        """Each issue that this person's earlier scans of the same address found, as the latest of them has it."""
        found = Issue.objects.filter(report__owner=self.owner, report__url=self.url, report__started__lte=self.started)
        return {issue.place: issue for issue in found.exclude(report=self.pk).defer("screenshot").order_by(
            "report__started", "report")}

    def scan_before(self):
        """The finished scan of the same address by the same person that this one is compared with, or None."""
        earlier = models.Q(started__lt=self.started) | models.Q(started=self.started, pk__lt=self.pk)
        return Report.objects.filter(earlier, owner=self.owner_id, url=self.url).exclude(status__in=UNFINISHED).first()


PLACE = ("kind", "url", "param")  # together these name an issue, in one scan and in the next


class Issue(models.Model):
    report = models.ForeignKey(Report, models.CASCADE, related_name="issues")
    kind, title, category = models.TextField(), models.TextField(), models.TextField()
    url, param, evidence = models.TextField(), models.TextField(blank=True), models.TextField(blank=True)
    confidence = models.TextField(choices=[(name, name) for name in CONFIDENCE])
    cwe, fix, vector = models.TextField(blank=True), models.TextField(blank=True), models.TextField(blank=True)
    score = models.FloatField()
    severity = models.TextField(choices=[(name, name) for name in SEVERITIES])
    source = models.TextField()
    screenshot = models.BinaryField(null=True, blank=True)
    note = models.TextField("notes", blank=True, max_length=10_000)  # written here, not on the desktop
    hidden = models.BooleanField(default=False)  # left out of all exports but the JSON, because they go to clients

    class Meta:
        ordering = ["-score", "title", "url"]

    @property
    def place(self):
        return self.kind, self.url, self.param

    def continue_from(self, before):
        """Take over what was written about this issue in an earlier scan."""
        self.note = before.note
        self.hidden = self.hidden or still_hidden(vars(before), vars(self))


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


class FailedLogin(models.Model):
    """The wrong passwords of the last minutes, so that nobody can go on guessing. They are in the database because the
    server's processes share no memory."""
    MAX, PAUSE = 10, timedelta(minutes=15)
    who = models.CharField(max_length=64, db_index=True)  # a hash, because people also type passwords in the name field
    at = models.DateTimeField(auto_now_add=True)

    @classmethod
    def expect(cls, name, address):
        """Count a login as failed before its password is checked, so that many at once cannot get past the limit.
        Returns what to delete if it succeeds, or None if there were too many."""
        who = hashlib.sha256(f"{address} {name}".encode()).hexdigest()
        with transaction.atomic():
            cls.objects.filter(at__lt=timezone.now() - cls.PAUSE).delete()
            found = cls.objects.filter(who=who)
            if found.count() >= cls.MAX:
                return None
            cls.objects.create(who=who)
        return found
