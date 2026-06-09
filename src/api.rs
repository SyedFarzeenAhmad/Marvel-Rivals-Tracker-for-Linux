//! Stub client for the marvelrivalsapi.com community REST API.
//!
//! Phase 1 scaffolding only — no HTTP is performed. The point is to fix the module seam
//! and the call surface so phase 2 only has to fill in method bodies (add `reqwest` +
//! `serde`, set the auth header, define the response structs).
//!
//! This module is intentionally not wired into the daemon's capture path yet.
#![allow(dead_code)]

use anyhow::{anyhow, bail, Result};

/// Base URL of the community API (see https://docs.marvelrivalsapi.com).
pub const API_BASE_URL: &str = "https://marvelrivalsapi.com/api/v1";

/// Environment variable holding the API key.
pub const API_KEY_ENV: &str = "MARVEL_RIVALS_API_KEY";

/// Client for the marvelrivalsapi.com REST API.
///
/// Phase 2 will hold a `reqwest::Client` and send the key in the `x-api-key` header
/// (confirm the exact header name against the live docs before implementing).
pub struct MarvelRivalsClient {
    base_url: String,
    api_key: String,
}

impl MarvelRivalsClient {
    /// Construct a client, reading the API key from `MARVEL_RIVALS_API_KEY`.
    pub fn from_env() -> Result<Self> {
        let api_key = std::env::var(API_KEY_ENV)
            .map_err(|_| anyhow!("set {API_KEY_ENV} to use the API client"))?;
        Ok(Self {
            base_url: API_BASE_URL.to_string(),
            api_key,
        })
    }

    /// Construct a client with an explicit base URL and key (useful for tests/mocks).
    pub fn new(base_url: impl Into<String>, api_key: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            api_key: api_key.into(),
        }
    }

    /// `GET /player/{username}` — career stats for a player.
    pub fn get_player(&self, _username: &str) -> Result<PlayerStats> {
        // Reference the fields so they aren't flagged unused until phase 2.
        let _ = (&self.base_url, &self.api_key);
        bail!("MarvelRivalsClient::get_player is not implemented yet (phase 2)")
    }

    /// `GET /heroes` — static hero catalogue.
    pub fn get_heroes(&self) -> Result<Vec<Hero>> {
        bail!("MarvelRivalsClient::get_heroes is not implemented yet (phase 2)")
    }

    /// `GET /teamups` — team-up combinations.
    pub fn get_teamups(&self) -> Result<Vec<TeamUp>> {
        bail!("MarvelRivalsClient::get_teamups is not implemented yet (phase 2)")
    }
}

/// Placeholder for deserialized player stats (phase 2 adds `serde` fields).
#[derive(Debug, Default)]
pub struct PlayerStats;

/// Placeholder for a hero entry.
#[derive(Debug, Default)]
pub struct Hero;

/// Placeholder for a team-up entry.
#[derive(Debug, Default)]
pub struct TeamUp;
