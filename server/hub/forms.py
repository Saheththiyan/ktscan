from django import forms
from django.contrib.auth.forms import AuthenticationForm, UserCreationForm
from django.contrib.auth.models import User

from .models import FailedLogin, Issue, Token


class IssueForm(forms.ModelForm):
    class Meta:
        model = Issue
        fields = ["note", "hidden"]


class LoginForm(AuthenticationForm):
    def clean(self):
        # The last address is the one that Caddy saw. Those before it can be made up.
        address = self.request.headers.get("X-Forwarded-For", "").rpartition(",")[2].strip()
        failed = FailedLogin.expect(self.cleaned_data.get("username"), address or self.request.META["REMOTE_ADDR"])
        if failed is None:
            raise forms.ValidationError("Too many wrong passwords. Wait 15 minutes, then try again.")
        data = super().clean()  # raises if the password is wrong
        if self.get_user():  # not if the password was left empty, which is not an error here
            failed.delete()
        return data


class TokenForm(forms.ModelForm):
    class Meta:
        model = Token
        fields = ["name"]
        labels = {"name": "Name of the computer"}


class PersonForm(UserCreationForm):
    class Meta(UserCreationForm.Meta):
        model = User
        fields = ["username", "is_staff"]
        labels = {"is_staff": "Administrator"}
        help_texts = {"username": "Letters, digits and @ . + - _ only.",
                      "is_staff": "Sees, edits and deletes everyone's reports, and manages accounts."}
