from django.contrib import admin

from .models import (
    AccessLog,
    DetectionEvent,
    ImportBatch,
    LoginHistory,
    OwnIP,
    Setting,
    SkippedLogLine,
)

admin.site.register(ImportBatch)
admin.site.register(AccessLog)
admin.site.register(SkippedLogLine)
admin.site.register(DetectionEvent)
admin.site.register(LoginHistory)
admin.site.register(OwnIP)
admin.site.register(Setting)