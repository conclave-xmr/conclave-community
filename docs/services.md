# Running Conclave independently

Participants choose their relays in `[transport.nostr]` in the local
[configuration](../config/config.example.toml). Run the [relay](relay.md)
yourself or agree on compatible third-party endpoints. Keep Tor required.
The example endpoints are external services with their own policies.

## What a provider can observe

A relay handles encrypted envelopes. Its operator can observe recipient tags,
connection times, message sizes and retention. A dedicated endpoint can link
activity to one customer. Encryption does not hide those observations.
Keep account identifiers and billing data out of messages and relay URLs.
Never give an operator wallet files, passwords, invitation tokens or daemon access.

## Moving providers

1. Arrange replacement endpoints with all signers over an authenticated channel.
2. Keep the old endpoints reachable during the transition. Finish outstanding
   proposals and confirm all signers have received pending messages.
3. Configure the same replacement relay set on all clients. Check that the write
   quorum is achievable and restart each coordinator with its updated config.
4. Verify delivery on a disposable test vault before retiring old endpoints.
   Changing configuration alone does not copy queued messages.

## Compatibility

An optional managed service can operate unmodified Community relays. Deployment,
billing and fleet monitoring belong outside the client. Local wallet verification,
approval, signing, recovery and offline file exchange must remain usable without
a service entitlement. Administrative dashboards must never substitute for local
transaction verification. No hosted service is required or promised by this release.
