package com.binitech.auth.adapters.outbound.persistence;

import com.binitech.auth.application.ports.outbound.AccountRepositoryPort;
import com.binitech.auth.domain.Account;
import com.mongodb.client.MongoCollection;
import com.mongodb.client.model.FindOneAndUpdateOptions;
import com.mongodb.client.model.ReturnDocument;
import java.time.Instant;
import java.util.*;
import org.bson.Document;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.stereotype.Repository;

@Repository
public class MongoAccountAdapter implements AccountRepositoryPort {
  private static final String OWNER = "ownerIdentityId";
  private static final String USERNAME = "username";
  private static final String PASSWORD = "password";
  private static final String TENANT_ID = "tenantId";
  private static final String ACTIVE = "active";
  private static final List<String> MEMBERSHIP_FIELDS =
      List.of("_id", "applicationId", USERNAME, TENANT_ID, "role", ACTIVE);

  private final MongoCollection<Document> identities;
  private final MongoCollection<Document> refreshTokens;
  private final String application;

  public MongoAccountAdapter(
      MongoTemplate mongo, @Value("${auth.application-id:pdv}") String application) {
    this.identities = mongo.getCollection("identities");
    this.refreshTokens = mongo.getCollection("refresh_tokens");
    this.application = application;
  }

  private Document scope() {
    return new Document("applicationId", application);
  }

  public Optional<Account> find(String id) {
    return Optional.ofNullable(identities.find(scope().append("_id", id)).first()).map(this::map);
  }

  public List<Account> findByUsername(String username) {
    return identities
        .find(scope().append(USERNAME, username).append(OWNER, null))
        .into(new ArrayList<>())
        .stream()
        .map(this::map)
        .toList();
  }

  public Account provision(Account a) {
    Document fields =
        new Document(USERNAME, a.username())
            .append(TENANT_ID, a.tenantId())
            .append(ACTIVE, a.active())
            .append("managedCredential", a.managedCredential())
            .append("recoveryEmail", a.recoveryEmail())
            .append("sessionVersion", 0L);
    if (a.linked()) {
      fields.append(OWNER, a.ownerId());
    } else {
      fields.append(PASSWORD, a.password());
    }
    Document result =
        identities.findOneAndUpdate(
            scope().append("_id", a.id()),
            new Document("$setOnInsert", fields),
            new FindOneAndUpdateOptions().upsert(true).returnDocument(ReturnDocument.AFTER));
    return map(result);
  }

  private Document passwordUpdate(String hash) {
    return new Document(
            "$set", new Document(PASSWORD, hash).append("updatedAt", Date.from(Instant.now())))
        .append("$inc", new Document("sessionVersion", 1L))
        .append("$unset", new Document("recoveryDigest", "").append("recoveryExpiresAt", ""));
  }

  private Document mutable() {
    return scope()
        .append(ACTIVE, new Document("$ne", false))
        .append("managedCredential", new Document("$ne", true));
  }

  public boolean changePassword(String id, String expectedHash, String replacementHash) {
    return identities
            .updateOne(
                mutable().append("_id", id).append(PASSWORD, expectedHash),
                passwordUpdate(replacementHash))
            .getModifiedCount()
        == 1;
  }

  public void requestRecovery(String id, String expectedHash, String digest, Instant expiresAt) {
    identities.updateOne(
        mutable().append("_id", id).append(PASSWORD, expectedHash),
        new Document(
            "$set",
            new Document("recoveryDigest", digest)
                .append("recoveryExpiresAt", Date.from(expiresAt))));
  }

  public boolean completeRecovery(String digest, String replacementHash, Instant now) {
    return identities
            .updateOne(
                mutable()
                    .append("recoveryDigest", digest)
                    .append("recoveryExpiresAt", new Document("$gt", Date.from(now))),
                passwordUpdate(replacementHash))
            .getModifiedCount()
        == 1;
  }

  public long purgeTenant(String tenantId) {
    Document filter = scope().append(TENANT_ID, tenantId);
    List<String> userIds =
        identities
            .find(filter)
            .projection(new Document("_id", 1))
            .map(d -> d.getString("_id"))
            .into(new ArrayList<>());
    userIds.forEach(id -> handOverCredential(id, tenantId));
    if (!userIds.isEmpty()) {
      refreshTokens.deleteMany(
          new Document("userId", new Document("$in", userIds)).append(TENANT_ID, tenantId));
    }
    return identities.deleteMany(filter).getDeletedCount();
  }

  private void handOverCredential(String ownerId, String tenantId) {
    Document heir =
        identities
            .find(scope().append(OWNER, ownerId).append(TENANT_ID, new Document("$ne", tenantId)))
            .sort(new Document("_id", 1))
            .first();
    Document owner = identities.find(scope().append("_id", ownerId)).first();
    if (heir == null || owner == null) {
      return;
    }
    String heirId = heir.getString("_id");
    identities.updateMany(
        scope().append(OWNER, ownerId).append("_id", new Document("$ne", heirId)),
        new Document("$set", new Document(OWNER, heirId)));
    Document credential = new Document(owner);
    MEMBERSHIP_FIELDS.forEach(credential::remove);
    identities.updateOne(
        scope().append("_id", heirId),
        new Document("$set", credential).append("$unset", new Document(OWNER, "")));
  }

  private Account map(Document d) {
    return new Account(
        d.getString("_id"),
        d.getString(USERNAME),
        d.getString(PASSWORD),
        d.getString(TENANT_ID),
        !Boolean.FALSE.equals(d.getBoolean(ACTIVE)),
        Boolean.TRUE.equals(d.getBoolean("managedCredential")),
        d.getString("recoveryEmail"),
        d.getString(OWNER));
  }
}
