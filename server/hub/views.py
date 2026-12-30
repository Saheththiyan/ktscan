import json
from dataclasses import dataclass, field
from functools import wraps

from django.contrib import messages
from django.contrib.auth import update_session_auth_hash
from django.contrib.auth.decorators import login_not_required
from django.contrib.auth.forms import PasswordChangeForm, SetPasswordForm
from django.contrib.auth.models import User
from django.db.models import Count, Max, Q
from django.http import Http404, HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils.http import urlencode
from django.utils.safestring import mark_safe
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST

from ktscan import report as shared
from ktscan.documents import DocumentError
from ktscan.scoring import SEVERITIES, severity_for

from .forms import IssueForm, PersonForm, TokenForm
from .middleware import POLICY
from .models import ISSUE_FIELDS, NOT_A_REPORT, PLACE, UNFINISHED, Issue, Report, Token


def _issues(user):
    return Issue.objects.filter(report__in=Report.visible_to(user))


def _listed(user):
    """Reports with what a list shows about each."""
    found = Report.visible_to(user).select_related("owner").defer("coverage", "technologies", "pages").annotate(
        found=Count("issues"), top=Max("issues__score")).order_by(
        *Report._meta.ordering)  # counting drops the usual order
    for report in found:
        report.severity = severity_for(report.top) if report.found else "None"  # as History on the desktop
    return found


# Reports

def dashboard(request):
    """Each site once, as its latest finished scan found it, so that older reports do not count. The same address scanned
    by two people is two sites, because one of them may have seen less, for example without a login."""
    scans = {}
    for report in Report.visible_to(request.user).select_related("owner").only("url", "started", "status", "owner__username"):
        scans.setdefault((report.owner_id, report.url), []).append(report)
    # The latest scan and the one before it. A scan that did not finish is used only if there is no other.
    sites = [[r for r in found if r.status not in UNFINISHED][:2] or found[:1] for found in scans.values()]
    issues = {report.pk: {} for pair in sites for report in pair}
    for pk, severity, *place in Issue.objects.filter(report__in=issues).values_list("report", "severity", *PLACE):
        issues[pk][tuple(place)] = severity
    for latest, *before in sites:
        now, old = issues[latest.pk], issues[before[0].pk] if before else {}
        found = list(now.values())
        latest.counts = [(severity, found.count(severity)) for severity in SEVERITIES]
        latest.urgent = "Critical" in found or "High" in found
        latest.compared = bool(before)
        latest.new = len(now.keys() - old.keys()) if before else 0
        latest.gone = len(old.keys() - now.keys())
    latest = sorted((pair[0] for pair in sites), key=lambda r: [count for _, count in r.counts], reverse=True)
    return render(request, "hub/dashboard.html", {
        "sites": latest, "urgent": [r for r in latest if r.urgent], "others": [r for r in latest if not r.urgent],
        "new": sum(r.new for r in latest), "severities": SEVERITIES})


@dataclass
class Folder:
    name: str = ""
    inside: dict = field(default_factory=dict)
    reports: list = field(default_factory=list)

    @property
    def folders(self):
        return list(self.inside.values())


def reports(request):
    """The folders as each person has them on the desktop. Administrators see them grouped by person."""
    def path(report):
        return ([report.owner.username] if request.user.is_staff else []) + report.folder

    wanted, found = request.GET.get("q", "").strip(), _listed(request.user)
    if wanted:
        titled = set(_issues(request.user).filter(title__icontains=wanted).values_list("report", flat=True))
        found = [report for report in found if report.pk in titled
                 or any(wanted.casefold() in text.casefold() for text in [report.url, *path(report)])]
    top = Folder()
    for report in sorted(found, key=lambda report: [name.casefold() for name in path(report)]):
        place = top
        for name in path(report):
            place = place.inside.setdefault(name, Folder(name))
        place.reports.append(report)
    return render(request, "hub/reports.html", {"top": top, "wanted": wanted, "total": len(found)})


def _compared(found):
    """The issues of a report by how they differ from the scan before, as {name in the address: issues}, and that scan."""
    def issues(report):
        return {issue.place: issue for issue in report.issues.defer("screenshot").annotate(
            pictured=Q(screenshot__isnull=False))}
    now, before = issues(found), found.scan_before()
    groups = {"": list(now.values())}
    if before:
        old = issues(before)
        groups |= {"new": [issue for place, issue in now.items() if place not in old],
                   "same": [issue for place, issue in now.items() if place in old],
                   "gone": [issue for place, issue in old.items() if place not in now]}
    for name in ("new", "gone"):
        for issue in groups.get(name, []):
            issue.change = name
    return groups, before


def report(request, pk):
    found = get_object_or_404(Report.visible_to(request.user).select_related("owner"), pk=pk)
    groups, before = _compared(found)
    show = request.GET.get("show", "")
    if show not in groups:
        raise Http404
    names = {"": "All", "new": "New", "same": "Found before", "gone": "Not found again"}
    shown = groups[show]
    for issue in shown:  # these functions escape everything that came from the scanned site
        issue.evidence_html = mark_safe(shared.evidence_html({"kind": issue.kind, "evidence": issue.evidence}))
        issue.opened = str(issue.pk) == request.GET.get("open")
    return render(request, "hub/report.html", {
        "report": found, "formats": [("html", "HTML"), ("pdf", "PDF"), ("docx", "Word"), ("json", "JSON")], "issues": shown, "show": show, "before": before,
        "hidden": sum(issue.hidden for issue in groups[""]),
        "filters": [(name, names[name], len(issues)) for name, issues in groups.items()],
        "counts": [(severity, total, unsure.strip("()")) for severity in SEVERITIES
                   for total, _, unsure in [shared.count([vars(i) for i in shown], severity).partition(" ")]],
        "coverage": mark_safe(shared.coverage_html(found.scan)),
        "tools": mark_safe(shared.tools_html(found.scan, [vars(i) for i in groups[""]])),
        "pages": mark_safe(shared.pages_html(found.pages))})


@require_POST
def delete_report(request, pk):
    found = get_object_or_404(Report.visible_to(request.user), pk=pk)
    found.delete()
    messages.success(request, f"The report on {found.url} was deleted.")
    return redirect("reports")


FILE_TYPES = {"html": "text/html; charset=utf-8", "pdf": "application/pdf", "json": "application/json",
              "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document"}


def export(request, pk, kind):
    """The same files as the desktop app writes, with the notes. The JSON has every issue, the others not the hidden ones."""
    if kind not in FILE_TYPES:
        raise Http404
    found = get_object_or_404(Report.visible_to(request.user), pk=pk)
    issues = list(found.issues.values("id", *ISSUE_FIELDS, "note", "hidden"))
    if kind != "json":
        issues = [issue for issue in issues if not issue["hidden"]]
    images = dict(found.issues.filter(screenshot__isnull=False).values_list("pk", "screenshot"))
    try:
        file = shared.export(kind, found.scan, issues, found.technologies, found.pages, images)
    except DocumentError:
        messages.error(request, "This server cannot make this kind of file yet. Ask whoever looks after it to update it.")
        return redirect("report", pk=found.pk)
    return HttpResponse(file, content_type=FILE_TYPES[kind],
                        headers={"Content-Disposition": f'attachment; filename="security-report-{found.pk}.{kind}"'})


@require_POST
def review(request, pk):
    issue = get_object_or_404(_issues(request.user).defer("screenshot"), pk=pk)
    form = IssueForm(request.POST, instance=issue)
    if form.is_valid():
        form.save()
        messages.success(request, f"Saved. “{issue.title}” is {'left out of' if issue.hidden else 'in'} the HTML, PDF and Word reports.")
    else:
        messages.error(request, "Not saved. " + " ".join(text for texts in form.errors.values() for text in texts))
    show = request.POST.get("showing", "")
    query = ({"show": show} if show in ("new", "same") else {}) | {"open": issue.pk}
    return redirect(f"{reverse('report', args=[issue.report_id])}?{urlencode(query)}#issue-{issue.pk}")


def screenshot(request, pk):
    image = get_object_or_404(_issues(request.user).filter(screenshot__isnull=False), pk=pk).screenshot
    return HttpResponse(image, content_type="image/png")


@csrf_exempt  # the token is not a cookie, so no other website can make a browser send it
@login_not_required
def upload(request):
    """For the desktop app, and the only page that a token opens. GET tells whose token it is, so that the app can test
    the connection. POST saves the report in the body."""
    token = Token.sent_with(request)
    if not token:
        return JsonResponse({"error": "The token is not valid."}, status=401)
    if request.method == "GET":
        return JsonResponse({"user": token.owner.username})
    if request.method != "POST":
        raise Http404
    body = request.read(shared.MAX_UPLOAD + 1)  # not request.body, which allows only 2.5 MB, as for all other pages
    if len(body) > shared.MAX_UPLOAD:
        return JsonResponse({"error": "The report is too large."}, status=413)
    try:
        data = json.loads(body)
        found = Report.load(token.owner, data, data.get("folder"))
    except NOT_A_REPORT:
        return JsonResponse({"error": "This is not a report that this server can read."}, status=400)
    return JsonResponse({"id": found.pk})


# Accounts

def _account(request, **context):
    context = {"password": PasswordChangeForm(request.user), "token": TokenForm(),
               "tokens": request.user.tokens.all()} | context
    # It would scroll past a new token, which is shown only once.
    context["password"].fields["old_password"].widget.attrs.pop("autofocus", None)
    return render(request, "hub/account.html", context)


def account(request):
    if request.method != "POST":
        return _account(request)
    form = PasswordChangeForm(request.user, request.POST)
    if not form.is_valid():
        return _account(request, password=form)
    update_session_auth_hash(request, form.save())  # logs out everywhere but here
    messages.success(request, "Your password was changed.")
    return redirect("account")


@require_POST
def add_token(request):
    form = TokenForm(request.POST)
    if not form.is_valid():
        return _account(request, token=form)
    response = _account(request, secret=Token.issue(request.user, form.cleaned_data["name"]))
    # For the copy button. Never do this on a page with text from a scanned site.
    response["Content-Security-Policy"] = POLICY + "; script-src 'self'"
    return response


@require_POST
def revoke_token(request, pk):
    get_object_or_404(request.user.tokens, pk=pk).delete()
    messages.success(request, "The token was revoked and no longer works.")
    return redirect("account")


def admins_only(view):
    @wraps(view)
    def check(request, *args, **kwargs):
        if not request.user.is_staff:
            raise Http404  # says no more than for a page that does not exist
        return view(request, *args, **kwargs)
    return check


@admins_only
def people(request):
    form = PersonForm(request.POST or None)
    form.fields["username"].widget.attrs.pop("autofocus", None)  # it would scroll past the message at the top
    if request.method == "POST" and form.is_valid():
        messages.success(request, f"{form.save().username} can now log in. Give them the password over a safe channel, "
                                  "and ask them to change it.")
        return redirect("people")
    return render(request, "hub/people.html", {
        "form": form, "people": User.objects.annotate(total=Count("reports")).order_by("username")})


CHANGES = {"disable": {"is_active": False}, "enable": {"is_active": True},
           "admin": {"is_staff": True}, "member": {"is_staff": False}}


@admins_only
@require_POST
def change_person(request, pk):
    person, change = get_object_or_404(User, pk=pk), CHANGES.get(request.POST.get("change"))
    if not change:
        raise Http404
    if person == request.user:  # so that at least one administrator always remains
        messages.error(request, "You cannot change your own account here. Ask another administrator.")
    else:
        User.objects.filter(pk=pk).update(**change)
        messages.success(request, f"{person.username} was updated.")
    return redirect("people")


@admins_only
def set_password(request, pk):
    person = get_object_or_404(User, pk=pk)
    form = SetPasswordForm(person, request.POST or None)
    if request.method == "POST" and form.is_valid():
        form.save()
        messages.success(request, f"{person.username} has a new password and was logged out everywhere.")
        return redirect("people")
    return render(request, "hub/set_password.html", {"form": form, "person": person})
