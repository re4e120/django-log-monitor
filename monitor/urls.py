from django.urls import path

from . import views

urlpatterns = [
    path('', views.dashboard, name='dashboard'),
    path('refresh/', views.refresh_logs, name='refresh_logs'),
    path('analysis/', views.analysis, name='analysis'),
    path('logs/', views.log_search, name='log_search'),
    path('ips/', views.ip_list, name='ip_list'),
    path('ips/<str:ip>/', views.ip_detail, name='ip_detail'),
    path('detections/', views.detection_list, name='detection_list'),
    path('detections/<int:event_id>/', views.detection_detail, name='detection_detail'),
    path('settings/', views.settings_view, name='settings_view'),
    path('login-history/', views.login_history_list, name='login_history_list'),
]