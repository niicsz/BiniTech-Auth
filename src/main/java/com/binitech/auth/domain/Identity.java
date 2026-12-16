package com.binitech.auth.domain;

public record Identity(
    String id,
    String username,
    String password,
    String role,
    String tenantId,
    Boolean active,
    String ownerId) {

  public Identity(
      String id, String username, String password, String role, String tenantId, Boolean active) {
    this(id, username, password, role, tenantId, active, null);
  }

  public String credentialId() {
    return ownerId == null ? id : ownerId;
  }

  public boolean isActive() {
    return !Boolean.FALSE.equals(active);
  }
}
