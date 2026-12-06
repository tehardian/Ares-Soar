use std::net::IpAddr;

use redis::AsyncCommands;
use redis::aio::ConnectionManager;

const WINDOW_SECS: i64 = 15 * 60;
const USER_LIMIT: i64 = 5;
const IP_LIMIT: i64 = 30;

fn user_key(username: &str, ip: IpAddr) -> String {
    format!("rl:u:{}:{ip}", username.to_lowercase())
}

fn ip_key(ip: IpAddr) -> String {
    format!("rl:ip:{ip}")
}

/// Counts this login attempt atomically, before the password is checked, so parallel
/// guesses can't all slip under the limit. Returns true when the attempt is blocked.
pub async fn attempt(
    redis: &ConnectionManager,
    username: &str,
    ip: IpAddr,
) -> redis::RedisResult<bool> {
    let (u, i) = (user_key(username, ip), ip_key(ip));
    let mut r = redis.clone();
    let (nu, ni): (i64, i64) = redis::pipe()
        .atomic()
        .incr(&u, 1)
        .cmd("EXPIRE")
        .arg(&u)
        .arg(WINDOW_SECS)
        .arg("NX")
        .ignore()
        .incr(&i, 1)
        .cmd("EXPIRE")
        .arg(&i)
        .arg(WINDOW_SECS)
        .arg("NX")
        .ignore()
        .query_async(&mut r)
        .await?;
    Ok(nu > USER_LIMIT || ni > IP_LIMIT)
}

/// A successful login un-counts itself: clears the username+IP counter and gives back its IP slot.
pub async fn succeeded(
    redis: &ConnectionManager,
    username: &str,
    ip: IpAddr,
) -> redis::RedisResult<()> {
    let mut r = redis.clone();
    let _: () = r.del(user_key(username, ip)).await?;
    let _: i64 = r.decr(ip_key(ip), 1).await?;
    Ok(())
}
