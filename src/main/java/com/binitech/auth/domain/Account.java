package com.binitech.auth.domain;

public record Account(
    String id,
    String username,
    String password,
    String tenantId,
    boolean active,
    boolean managedCredential,
    String recoveryEmail,
    String ownerId) {

  public Account(
      String id,
      String username,
      String password,
      String tenantId,
      boolean active,
      boolean managedCredential,
      String recoveryEmail) {
    this(id, username, password, tenantId, active, managedCredential, recoveryEmail, null);
  }

  public static Account linkedTo(Account owner, String id, String tenantId) {
    return new Account(id, owner.username(), null, tenantId, true, false, null, owner.id());
  }

  public boolean linked() {
    return ownerId != null;
  }

  public String credentialId() {
    return linked() ? ownerId : id;
  }
}
