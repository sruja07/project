package com.project.cyberpro;

import org.springframework.stereotype.Service;

import com.project.cyberpro.entity.ActivityLog;
import com.project.cyberpro.entity.Project;

// Writes the audit trail shown on the Activity Feed page and dashboard
@Service
public class ActivityService {

    private final ActivityLogRepository activityLogRepository;

    public ActivityService(ActivityLogRepository activityLogRepository) {
        this.activityLogRepository = activityLogRepository;
    }

    public void log(String username, String action, String objectType, Long objectId,
                    String details, Project project) {
        ActivityLog entry = new ActivityLog();
        entry.setUsername(username);
        entry.setAction(action);
        entry.setObjectType(objectType);
        entry.setObjectId(objectId);
        entry.setDetails(details != null && details.length() > 1000 ? details.substring(0, 1000) : details);
        entry.setProject(project);
        activityLogRepository.save(entry);
    }
}
