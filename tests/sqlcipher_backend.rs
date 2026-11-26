//! The agent feature must provide a working native backend even when built alone.
#![cfg(feature = "sqlcipher")]

use sqlx::{sqlite::SqliteConnectOptions, Connection, SqliteConnection};

#[tokio::test]
async fn sqlcipher_feature_encrypts_and_reopens_a_database() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("encrypted.sqlite");
    let options = SqliteConnectOptions::new()
        .filename(&path)
        .create_if_missing(true)
        .pragma("key", "'synthetic-release-fixture'");
    let mut connection = SqliteConnection::connect_with(&options).await.unwrap();
    sqlx::query("CREATE TABLE probe(value TEXT NOT NULL)")
        .execute(&mut connection)
        .await
        .unwrap();
    sqlx::query("INSERT INTO probe(value) VALUES ('backend available')")
        .execute(&mut connection)
        .await
        .unwrap();
    connection.close().await.unwrap();
    let bytes = std::fs::read(&path).unwrap();
    assert_ne!(&bytes[..16], b"SQLite format 3\0");

    let mut reopened = SqliteConnection::connect_with(&options.create_if_missing(false))
        .await
        .unwrap();
    let value: String = sqlx::query_scalar("SELECT value FROM probe")
        .fetch_one(&mut reopened)
        .await
        .unwrap();
    assert_eq!(value, "backend available");
    reopened.close().await.unwrap();
}
