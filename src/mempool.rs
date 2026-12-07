use serde::{Deserialize, Serialize};
use std::{collections::HashSet, fs, path::Path};

use crate::{UtxoLedger, UtxoTransaction, UtxoValidationError};

/// A temporary pool of valid transactions waiting to be confirmed.
///
/// The mempool maintains its own ledger copy so pending transactions cannot
/// spend the same output more than once.
#[derive(Clone, Debug)]
pub struct UtxoMempool {
    transactions: Vec<UtxoTransaction>,
    transaction_ids: HashSet<[u8; 32]>,
    pending_ledger: UtxoLedger,
}

/// Errors that can occur when adding a transaction to the mempool.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MempoolError {
    DuplicateTransaction,
    InvalidTransaction(UtxoValidationError),
}

impl std::fmt::Display for MempoolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DuplicateTransaction => {
                write!(f, "transaction is already in the mempool")
            }
            Self::InvalidTransaction(error) => write!(f, "invalid transaction: {error}"),
        }
    }
}

impl std::error::Error for MempoolError {}

impl UtxoMempool {
    /// Creates an empty mempool based on the current confirmed ledger.
    pub fn new(confirmed_ledger: &UtxoLedger) -> Self {
        Self {
            transactions: Vec::new(),
            transaction_ids: HashSet::new(),
            pending_ledger: confirmed_ledger.clone(),
        }
    }

    /// Adds a transaction after validating it against confirmed and pending
    /// ledger state.
    pub fn add_transaction(
        &mut self,
        transaction: UtxoTransaction,
    ) -> Result<[u8; 32], MempoolError> {
        let transaction_id = transaction.transaction_id();

        if self.transaction_ids.contains(&transaction_id) {
            return Err(MempoolError::DuplicateTransaction);
        }

        self.pending_ledger
            .apply_transaction(&transaction)
            .map_err(MempoolError::InvalidTransaction)?;

        self.transaction_ids.insert(transaction_id);
        self.transactions.push(transaction);

        Ok(transaction_id)
    }

    /// Rebuilds the mempool against a newer confirmed ledger.
    ///
    /// Transactions are reconsidered in their original acceptance order.
    /// Already-confirmed, conflicting, or otherwise invalid transactions are
    /// dropped. Valid dependent transactions can remain if their parent
    /// transaction is now confirmed or remains pending.
    pub fn reconcile(&mut self, confirmed_ledger: &UtxoLedger) {
        let mut rebuilt_ledger = confirmed_ledger.clone();
        let mut rebuilt_transactions = Vec::new();
        let mut rebuilt_ids = HashSet::new();

        for transaction in &self.transactions {
            let transaction_id = transaction.transaction_id();

            if rebuilt_ids.contains(&transaction_id) {
                continue;
            }

            if rebuilt_ledger.apply_transaction(transaction).is_ok() {
                rebuilt_ids.insert(transaction_id);
                rebuilt_transactions.push(transaction.clone());
            }
        }

        self.pending_ledger = rebuilt_ledger;
        self.transactions = rebuilt_transactions;
        self.transaction_ids = rebuilt_ids;
    }

    /// Returns the number of pending transactions.
    pub fn len(&self) -> usize {
        self.transactions.len()
    }

    /// Returns whether the mempool contains no transactions.
    pub fn is_empty(&self) -> bool {
        self.transactions.is_empty()
    }

    /// Checks whether a transaction ID is already pending.
    pub fn contains(&self, transaction_id: &[u8; 32]) -> bool {
        self.transaction_ids.contains(transaction_id)
    }

    /// Iterates over pending transactions in their acceptance order.
    pub fn transactions(&self) -> impl Iterator<Item = &UtxoTransaction> {
        self.transactions.iter()
    }

    /// Serializes pending transactions to a JSON file.
    pub fn save_json(&self, path: &Path) -> Result<(), String> {
        let payload = PersistedMempool {
            transactions: self.transactions.clone(),
        };
        let encoded = serde_json::to_string_pretty(&payload)
            .map_err(|e| format!("mempool encode error: {e}"))?;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| format!("mempool dir error: {e}"))?;
            }
        }
        fs::write(path, encoded).map_err(|e| format!("mempool write error: {e}"))
    }

    /// Loads pending transactions from a JSON file and validates them against `confirmed_ledger`.
    pub fn load_json(path: &Path, confirmed_ledger: &UtxoLedger) -> Result<Self, String> {
        let raw = fs::read_to_string(path).map_err(|e| format!("mempool read error: {e}"))?;
        let payload: PersistedMempool =
            serde_json::from_str(&raw).map_err(|e| format!("mempool parse error: {e}"))?;
        let mut pool = Self::new(confirmed_ledger);
        for tx in payload.transactions {
            pool.add_transaction(tx)
                .map_err(|e| format!("persisted mempool tx rejected: {e}"))?;
        }
        Ok(pool)
    }
}

#[derive(Serialize, Deserialize)]
struct PersistedMempool {
    transactions: Vec<UtxoTransaction>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{UtxoInput, UtxoOutPoint, UtxoOutput};
    use ed25519_dalek::SigningKey;

    fn sample_utxo(key: &SigningKey, amount_units: u64) -> (UtxoOutPoint, UtxoOutput) {
        (
            UtxoOutPoint {
                transaction_id: [7u8; 32],
                output_index: 0,
            },
            UtxoOutput {
                recipient: key
                    .verifying_key()
                    .to_bytes()
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect(),
                amount_units,
            },
        )
    }

    fn sample_spend(
        key: &SigningKey,
        outpoint: UtxoOutPoint,
        amount_units: u64,
    ) -> UtxoTransaction {
        let mut transaction = UtxoTransaction {
            network_id: crate::cheraks_mainnet_id(),
            inputs: vec![UtxoInput {
                previous_output: outpoint,
                public_key: [0u8; 32],
                signature: [0u8; 64],
            }],
            outputs: vec![UtxoOutput {
                recipient: "recipient_01".to_string(),
                amount_units,
            }],
        };

        assert!(transaction.sign_all_inputs(std::slice::from_ref(key)));
        transaction
    }

    #[test]
    fn new_mempool_starts_empty() {
        let ledger = UtxoLedger::new();
        let mempool = UtxoMempool::new(&ledger);

        assert!(mempool.is_empty());
        assert_eq!(mempool.len(), 0);
    }

    #[test]
    fn accepts_valid_signed_transaction() {
        let key = SigningKey::from_bytes(&rand::random());
        let (outpoint, output) = sample_utxo(&key, 100);

        let mut ledger = UtxoLedger::new();
        ledger
            .insert_initial_output(outpoint.clone(), output)
            .unwrap();

        let transaction = sample_spend(&key, outpoint, 90);
        let expected_id = transaction.transaction_id();

        let mut mempool = UtxoMempool::new(&ledger);
        let accepted_id = mempool.add_transaction(transaction).unwrap();

        assert_eq!(accepted_id, expected_id);
        assert_eq!(mempool.len(), 1);
        assert!(mempool.contains(&expected_id));
    }

    #[test]
    fn rejects_duplicate_transaction() {
        let key = SigningKey::from_bytes(&rand::random());
        let (outpoint, output) = sample_utxo(&key, 100);

        let mut ledger = UtxoLedger::new();
        ledger
            .insert_initial_output(outpoint.clone(), output)
            .unwrap();

        let transaction = sample_spend(&key, outpoint, 90);
        let mut mempool = UtxoMempool::new(&ledger);

        mempool.add_transaction(transaction.clone()).unwrap();

        assert_eq!(
            mempool.add_transaction(transaction),
            Err(MempoolError::DuplicateTransaction)
        );
        assert_eq!(mempool.len(), 1);
    }

    #[test]
    fn rejects_two_pending_transactions_spending_the_same_output() {
        let key = SigningKey::from_bytes(&rand::random());
        let (outpoint, output) = sample_utxo(&key, 100);

        let mut ledger = UtxoLedger::new();
        ledger
            .insert_initial_output(outpoint.clone(), output)
            .unwrap();

        let first = sample_spend(&key, outpoint.clone(), 90);
        let second = sample_spend(&key, outpoint, 80);

        let mut mempool = UtxoMempool::new(&ledger);
        mempool.add_transaction(first).unwrap();

        assert!(matches!(
            mempool.add_transaction(second),
            Err(MempoolError::InvalidTransaction(_))
        ));
        assert_eq!(mempool.len(), 1);
    }

    #[test]
    fn reconcile_removes_transaction_confirmed_in_new_ledger() {
        let key = SigningKey::from_bytes(&rand::random());
        let (outpoint, output) = sample_utxo(&key, 100);

        let mut initial_ledger = UtxoLedger::new();
        initial_ledger
            .insert_initial_output(outpoint.clone(), output)
            .unwrap();

        let transaction = sample_spend(&key, outpoint, 90);
        let transaction_id = transaction.transaction_id();

        let mut mempool = UtxoMempool::new(&initial_ledger);
        mempool.add_transaction(transaction.clone()).unwrap();

        let mut confirmed_ledger = initial_ledger.clone();
        confirmed_ledger.apply_transaction(&transaction).unwrap();

        mempool.reconcile(&confirmed_ledger);

        assert!(mempool.is_empty());
        assert!(!mempool.contains(&transaction_id));
    }

    #[test]
    fn reconcile_keeps_unconfirmed_valid_transaction() {
        let first_key = SigningKey::from_bytes(&rand::random());
        let second_key = SigningKey::from_bytes(&rand::random());

        let (first_outpoint, first_output) = sample_utxo(&first_key, 100);
        let (mut second_outpoint, second_output) = sample_utxo(&second_key, 100);
        second_outpoint.transaction_id = [8u8; 32];

        let mut initial_ledger = UtxoLedger::new();
        initial_ledger
            .insert_initial_output(first_outpoint.clone(), first_output)
            .unwrap();
        initial_ledger
            .insert_initial_output(second_outpoint.clone(), second_output)
            .unwrap();

        let confirmed_transaction = sample_spend(&first_key, first_outpoint, 90);
        let pending_transaction = sample_spend(&second_key, second_outpoint, 80);
        let pending_id = pending_transaction.transaction_id();

        let mut mempool = UtxoMempool::new(&initial_ledger);
        mempool
            .add_transaction(confirmed_transaction.clone())
            .unwrap();
        mempool.add_transaction(pending_transaction).unwrap();

        let mut confirmed_ledger = initial_ledger.clone();
        confirmed_ledger
            .apply_transaction(&confirmed_transaction)
            .unwrap();

        mempool.reconcile(&confirmed_ledger);

        assert_eq!(mempool.len(), 1);
        assert!(mempool.contains(&pending_id));
    }

    #[test]
    fn reconcile_drops_pending_transaction_spent_by_confirmed_transaction() {
        let key = SigningKey::from_bytes(&rand::random());
        let (outpoint, output) = sample_utxo(&key, 100);

        let mut initial_ledger = UtxoLedger::new();
        initial_ledger
            .insert_initial_output(outpoint.clone(), output)
            .unwrap();

        let pending_transaction = sample_spend(&key, outpoint.clone(), 90);
        let confirmed_transaction = sample_spend(&key, outpoint, 80);
        let pending_id = pending_transaction.transaction_id();

        let mut mempool = UtxoMempool::new(&initial_ledger);
        mempool.add_transaction(pending_transaction).unwrap();

        let mut confirmed_ledger = initial_ledger.clone();
        confirmed_ledger
            .apply_transaction(&confirmed_transaction)
            .unwrap();

        mempool.reconcile(&confirmed_ledger);

        assert!(mempool.is_empty());
        assert!(!mempool.contains(&pending_id));
    }

    #[test]
    fn reconcile_keeps_child_when_parent_is_confirmed() {
        let parent_key = SigningKey::from_bytes(&rand::random());
        let child_key = SigningKey::from_bytes(&rand::random());

        let (initial_outpoint, initial_output) = sample_utxo(&parent_key, 100);

        let child_address: String = child_key
            .verifying_key()
            .to_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();

        let mut initial_ledger = UtxoLedger::new();
        initial_ledger
            .insert_initial_output(initial_outpoint.clone(), initial_output)
            .unwrap();

        let mut parent = UtxoTransaction {
            network_id: crate::cheraks_mainnet_id(),
            inputs: vec![UtxoInput {
                previous_output: initial_outpoint,
                public_key: [0u8; 32],
                signature: [0u8; 64],
            }],
            outputs: vec![UtxoOutput {
                recipient: child_address,
                amount_units: 90,
            }],
        };
        assert!(parent.sign_all_inputs(std::slice::from_ref(&parent_key)));

        let parent_id = parent.transaction_id();
        let child_outpoint = UtxoOutPoint {
            transaction_id: parent_id,
            output_index: 0,
        };

        let child = sample_spend(&child_key, child_outpoint, 80);
        let child_id = child.transaction_id();

        let mut mempool = UtxoMempool::new(&initial_ledger);
        mempool.add_transaction(parent.clone()).unwrap();
        mempool.add_transaction(child).unwrap();

        let mut confirmed_ledger = initial_ledger.clone();
        confirmed_ledger.apply_transaction(&parent).unwrap();

        mempool.reconcile(&confirmed_ledger);

        assert_eq!(mempool.len(), 1);
        assert!(mempool.contains(&child_id));
        assert!(!mempool.contains(&parent_id));
    }

    #[test]
    fn reconcile_keeps_pending_parent_and_child() {
        let parent_key = SigningKey::from_bytes(&rand::random());
        let child_key = SigningKey::from_bytes(&rand::random());

        let (initial_outpoint, initial_output) = sample_utxo(&parent_key, 100);

        let child_address: String = child_key
            .verifying_key()
            .to_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();

        let mut initial_ledger = UtxoLedger::new();
        initial_ledger
            .insert_initial_output(initial_outpoint.clone(), initial_output)
            .unwrap();

        let mut parent = UtxoTransaction {
            network_id: crate::cheraks_mainnet_id(),
            inputs: vec![UtxoInput {
                previous_output: initial_outpoint,
                public_key: [0u8; 32],
                signature: [0u8; 64],
            }],
            outputs: vec![UtxoOutput {
                recipient: child_address,
                amount_units: 90,
            }],
        };
        assert!(parent.sign_all_inputs(std::slice::from_ref(&parent_key)));

        let parent_id = parent.transaction_id();

        let child_outpoint = UtxoOutPoint {
            transaction_id: parent_id,
            output_index: 0,
        };

        let child = sample_spend(&child_key, child_outpoint, 80);
        let child_id = child.transaction_id();

        let mut mempool = UtxoMempool::new(&initial_ledger);
        mempool.add_transaction(parent).unwrap();
        mempool.add_transaction(child).unwrap();

        mempool.reconcile(&initial_ledger);

        assert_eq!(mempool.len(), 2);
        assert!(mempool.contains(&parent_id));
        assert!(mempool.contains(&child_id));

        let transaction_ids: Vec<_> = mempool
            .transactions()
            .map(UtxoTransaction::transaction_id)
            .collect();

        assert_eq!(transaction_ids, vec![parent_id, child_id]);
    }
}
