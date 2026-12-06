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

/// True when either the username+IP or the IP counter is at its limit.
pub async fn blocked(
    redis: &ConnectionManager,
    username: &str,
    ip: IpAddr,
) -> redis::RedisResult<bool> {
    let mut r = redis.clone();
    let (u, i): (Option<i64>, Option<i64>) = redis::pipe()
        .get(user_key(username, ip))
        .get(ip_key(ip))
        .query_async(&mut r)
        .await?;
    Ok(u.unwrap_or(0) >= USER_LIMIT || i.unwrap_or(0) >= IP_LIMIT)
}

pub async fn fail(redis: &ConnectionManager, username: &str, ip: IpAddr) -> redis::RedisResult<()> {
    let mut r = redis.clone();
    for k in [user_key(username, ip), ip_key(ip)] {
        let n: i64 = r.incr(&k, 1).await?;
        if n == 1 {
            let _: () = r.expire(&k, WINDOW_SECS).await?;
        }
    }
    Ok(())
}

pub async fn clear_user(
    redis: &ConnectionManager,
    username: &str,
    ip: IpAddr,
) -> redis::RedisResult<()> {
    let _: () = redis.clone().del(user_key(username, ip)).await?;
    Ok(())
}
