A blockchain-based age verification solution that allows users to prove they meet age requirements without exposing their actual birth date or personal identity information.

## Overview

This smart contract enables privacy-preserving age verification using cryptographic commitments. Users can register their age information in an encrypted form and later prove they meet specific age thresholds without revealing their exact age or identity.

## Core Features

### Age Commitment Registration
- Users submit cryptographic hash commitments of their age data
- Verifiers can be designated to attest to age claims
- Each commitment is timestamped and tracked on-chain

### Threshold Verification
- Supports common age thresholds (13, 16, 18, 21, 25)
- Users can prove they meet requirements without revealing exact age
- Verification status tracked with expiration timestamps

### Verifier Network
- Authorized verifiers can validate age commitments
- Multi-tier trust system for different verification levels
- Verifier reputation tracking

### Privacy Protection
- Zero-knowledge approach: actual dates never stored
- Hash-based commitments prevent data exposure
- Optional credential revocation for compromised verifications

## Technical Architecture

The contract manages three primary data structures:

1. **Age Commitments**: Cryptographic hashes linking users to their age proofs
2. **Verification Records**: Attestations that users meet specific age thresholds
3. **Verifier Registry**: Authorized entities that can validate age claims

## Use Cases

- Online services requiring age-appropriate access
- Age-restricted content platforms
- Compliance verification for regulated industries
- Identity-preserving authentication systems

## Security Model

The system relies on trusted verifiers to validate age claims without storing sensitive data. Users maintain control over their commitments and can update or revoke them as needed.

## Getting Started

1. Deploy the contract to your preferred Stacks network
2. Register as a verifier (requires contract owner approval)
3. Submit age commitments for verification
4. Verify age thresholds as needed

## Development

Built with Clarity smart contract language for the Stacks blockchain.

### Requirements
- Clarinet CLI
- Stacks blockchain access

### Testing
```bash
clarinet check
clarinet test
```

## License

MIT License - Educational and research purposes.
