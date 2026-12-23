# Changelog

This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Access messages: the app ends a room token, makes its connection read-only,
  or carries the connection on with the next token (`POST /<room>`, signed).
- A room token may carry a short limit (`s`) and its environment (`e`), which
  has rooms of its own. Tokens without them work as before.

### Security

- Security fixes: update as soon as you can.

## [0.5.4] - 2024-05-12

- Changing k3s cluster

## [0.5.0] - 2024-02-19

- Custom work on the auth

## [0.4.0] - 2024-01-29

### Added

- Initial versioning

### Changed

### Removed
