from django.urls import path

from . import views

urlpatterns = [
    path('', views.dashboard, name='dashboard'),
    path('refresh/', views.refresh_logs, name='refresh_logs'),
    path('analysis/', views.analysis, name='analysis'),
    path('logs/', views.log_search, name='log_search'),
]