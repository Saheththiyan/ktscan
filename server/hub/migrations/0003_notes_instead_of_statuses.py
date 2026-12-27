from django.db import migrations
from django.db.models import Value
from django.db.models.functions import Concat


def keep_in_notes(apps, schema_editor):
    """Statuses are gone, but what people decided should not be."""
    issues = apps.get_model("hub", "Issue").objects
    for state, text in (("fixed", "Fixed"), ("accepted", "Accepted risk"), ("false-positive", "False positive")):
        issues.filter(state=state).update(note=Concat(Value(f"Marked as: {text}. "), "note"))


class Migration(migrations.Migration):
    dependencies = [("hub", "0002_report_uid")]
    operations = [migrations.RunPython(keep_in_notes, migrations.RunPython.noop),
                  migrations.RemoveField(model_name="issue", name="state")]
