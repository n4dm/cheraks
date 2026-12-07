use cheraks::{
    mempool::UtxoMempool,
    network::NetworkConfig,
    storage::{self, StorageError},
    wallet::Wallet,
    Blockchain, NetworkId, UtxoInput, UtxoLedger, UtxoOutPoint, UtxoOutput, UtxoTransaction,
    ATOMIC_UNITS_PER_CHK, MAX_SUPPLY_CHK,
};
use rusqlite::{Connection, OpenFlags};
use std::{
    env,
    error::Error,
    fs::{self, OpenOptions},
    io::{self, BufRead, Write},
    path::{Path, PathBuf},
    process,
};

const DEFAULT_DIFFICULTY: usize = 2;

fn main() {
    if let Err(error) = run() {
        eprintln!("Error: {error}");
        process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = env::args().skip(1).collect();

    if args.len() < 3 || args[0] != "--network" {
        print_usage();
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid CLI arguments").into());
    }

    let config = NetworkConfig::from_name(&args[1])
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;

    let network_name = match config.network {
        cheraks::network::Network::Mainnet => "mainnet",
        cheraks::network::Network::Testnet => "testnet",
    };

    // New network-aware databases. Legacy databases remain untouched.
    let database_path = PathBuf::from("data")
        .join(format!("{network_name}-v2"))
        .join("cheraks.db");

    println!("Cheraks (CHK) — network node");
    println!("WARNING: prototype only. Coins have no monetary value.");
    println!("Network: {}", config.name);
    println!("Network ID: {}", config.network_id_hex());
    println!("Database: {}", database_path.display());
    println!("Maximum intended supply: {MAX_SUPPLY_CHK} CHK\n");

    match args[2].as_str() {
        "init" => {
            if args.len() != 3 {
                print_usage();
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "init does not take extra arguments",
                )
                .into());
            }
            initialize_network(&database_path, config.network_id)
        }
        "status" => {
            if args.len() != 3 {
                print_usage();
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "status does not take extra arguments",
                )
                .into());
            }
            require_database(&database_path)?;
            show_status(&database_path, config.network_id)
        }
        "migrate" => {
            if args.len() != 3 {
                print_usage();
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "migrate does not take extra arguments",
                )
                .into());
            }
            require_database(&database_path)?;
            migrate_database(&database_path, config.network_id)
        }
        "mine" => {
            if args.len() < 4 || args.len() > 5 {
                print_usage();
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "expected mine <reward_address> [data]",
                )
                .into());
            }
            require_database(&database_path)?;
            let reward_address = args[3].as_str();
            let data = args.get(4).map(String::as_str).unwrap_or("cli mined block");
            mine_block(
                &database_path,
                network_name,
                config.network_id,
                reward_address,
                data,
            )
        }
        "send" => {
            if args.len() < 5 || args.len() > 7 {
                print_usage();
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "expected send <to_address> <amount_units> [fee_units] [wallet_path]",
                )
                .into());
            }
            require_database(&database_path)?;
            let to_address = args[3].as_str();
            let amount_units: u64 = args[4].parse().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "amount_units must be a valid u64",
                )
            })?;
            let fee_units: u64 = match args.get(5) {
                Some(raw_fee) => raw_fee.parse().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "fee_units must be a valid u64")
                })?,
                None => 0,
            };
            let wallet_path = resolve_wallet_path(network_name, args.get(6).map(String::as_str));
            send_transaction_cli(
                &database_path,
                network_name,
                config.network_id,
                to_address,
                amount_units,
                fee_units,
                &wallet_path,
            )
        }
        "wallet-create" => {
            if args.len() > 4 {
                print_usage();
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "expected wallet-create [wallet_path]",
                )
                .into());
            }
            let wallet_path = resolve_wallet_path(network_name, args.get(3).map(String::as_str));
            create_wallet_cli(&wallet_path)
        }
        "wallet-address" => {
            if args.len() > 4 {
                print_usage();
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "expected wallet-address [wallet_path]",
                )
                .into());
            }
            let wallet_path = resolve_wallet_path(network_name, args.get(3).map(String::as_str));
            show_wallet_address_cli(&wallet_path)
        }
        "balance" => {
            if args.len() < 4 || args.len() > 4 {
                print_usage();
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "expected balance <address>",
                )
                .into());
            }
            require_database(&database_path)?;
            show_balance_cli(&database_path, config.network_id, args[3].as_str())
        }
        "mempool" => {
            if args.len() != 3 {
                print_usage();
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "mempool does not take extra arguments").into());
            }
            require_database(&database_path)?;
            let connection = Connection::open_with_flags(&database_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            let (_chain, confirmed_ledger) = load_confirmed_ledger(&connection, config.network_id)?;
            let pool = load_or_create_mempool(network_name, &confirmed_ledger)?;
            let txs: Vec<_> = pool.transactions().collect();
            println!("Pending mempool transactions: {}", txs.len());
            for (idx, tx) in txs.iter().enumerate() {
                let tx_id_hex: String = tx.transaction_id().iter().map(|b| format!("{b:02x}")).collect();
                let total_out: u64 = tx.outputs.iter().map(|o| o.amount_units).sum();
                println!("  [{}] id={} inputs={} outputs={} total_out_units={}", idx + 1, tx_id_hex, tx.inputs.len(), tx.outputs.len(), total_out);
            }
            Ok(())
        }
        "tx" => {
        if args.len() != 4 {
            print_usage();
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "expected tx <tx_id_hex>").into());
        }
        require_database(&database_path)?;
        let query_id = args[3].trim().to_lowercase();
        let connection = Connection::open_with_flags(&database_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let (_chain, _confirmed_ledger) = load_confirmed_ledger(&connection, config.network_id)?;
        match storage::find_utxo_transaction_in_db(&connection, &query_id) {
            Ok(Some((height, block_hash, tx))) => {
                let total_out: u64 = tx.outputs.iter().map(|o| o.amount_units).sum();
                println!("Confirmed transaction: {query_id}");
                println!("Block height: {height} | Block hash: {block_hash}");
                println!("Inputs: {} | Outputs: {} | Total output units: {total_out}", tx.inputs.len(), tx.outputs.len());
                for (i, out) in tx.outputs.iter().enumerate() {
                    println!("  output[{i}]: to={} amount_units={}", out.recipient, out.amount_units);
                }
            }
            Ok(None) => {
                println!("Transaction not found in confirmed blocks: {query_id}");
            }
            Err(e) => return Err(io::Error::other(e.to_string()).into()),
        }
        Ok(())
    }
        _ => {
            print_usage();
            Err(io::Error::new(io::ErrorKind::InvalidInput, "unknown command").into())
        }
    }
}

fn initialize_network(
    database_path: &PathBuf,
    network_id: NetworkId,
) -> Result<(), Box<dyn Error>> {
    // Never overwrite an existing database.
    if database_path.exists() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "Database already exists: {}. Initialization cancelled; existing data was not changed.",
                database_path.display()
            ),
        )
        .into());
    }

    // Mine and validate the network-specific genesis before creating a file.
    println!("Mining network-specific genesis block...");
    let chain = Blockchain::try_new_for_network(DEFAULT_DIFFICULTY, network_id)?;

    let initial_ledger = UtxoLedger::new_for_network(network_id);
    let ledger = initial_ledger.clone();

    let parent = database_path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Invalid database directory"))?;

    fs::create_dir_all(parent)?;

    // create_new provides an additional guard against overwriting a file.
    let _new_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(database_path)?;

    let mut connection = storage::open_database(database_path)?;

    storage::save_blockchain_with_utxo_ledger(&mut connection, &chain, &initial_ledger, &ledger)?;

    println!("\nNetwork initialized successfully.");
    print_chain_status(&chain);
    println!("UTXO state: Persisted and verified");
    println!("Unspent outputs: {}", ledger.unspent_count());
    println!("Spent outputs: {}", ledger.spent_count());

    Ok(())
}

fn require_database(database_path: &std::path::Path) -> Result<(), Box<dyn Error>> {
    if !database_path.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "Database not found: {}. Run the init command first.",
                database_path.display()
            ),
        )
        .into());
    }

    Ok(())
}

fn show_status(
    database_path: &PathBuf,
    expected_network_id: NetworkId,
) -> Result<(), Box<dyn Error>> {
    // Status must never modify the database.
    let connection = Connection::open_with_flags(database_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;

    let initial_ledger = UtxoLedger::new_for_network(expected_network_id);

    match storage::load_blockchain_with_utxo_ledger(&connection, &initial_ledger) {
        Ok((chain, ledger)) => {
            verify_network(chain.network_id(), expected_network_id)?;

            println!("Database status: VALID");
            print_chain_status(&chain);
            println!("UTXO state: Persisted and verified");
            println!("Unspent outputs: {}", ledger.unspent_count());
            println!("Spent outputs: {}", ledger.spent_count());
        }
        Err(StorageError::MissingUtxoState) => {
            let chain = storage::load_blockchain(&connection)?;
            verify_network(chain.network_id(), expected_network_id)?;

            let ledger = chain.replay_utxo_ledger(&initial_ledger).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "Blockchain UTXO replay failed")
            })?;

            println!("Database status: VALID");
            print_chain_status(&chain);
            println!("UTXO state: Reconstructed in memory");
            println!("Unspent outputs: {}", ledger.unspent_count());
            println!("Spent outputs: {}", ledger.spent_count());
            println!("Migration required: yes");
            println!("Run the explicit migrate command to persist this state.");
        }
        Err(error) => return Err(Box::new(error)),
    }

    Ok(())
}

fn migrate_database(
    database_path: &PathBuf,
    expected_network_id: NetworkId,
) -> Result<(), Box<dyn Error>> {
    let mut connection = storage::open_database(database_path)?;
    let initial_ledger = UtxoLedger::new_for_network(expected_network_id);

    match storage::load_blockchain_with_utxo_ledger(&connection, &initial_ledger) {
        Ok((chain, ledger)) => {
            verify_network(chain.network_id(), expected_network_id)?;

            println!("Database is already migrated and valid.");
            print_chain_status(&chain);
            println!("Unspent outputs: {}", ledger.unspent_count());
            println!("Spent outputs: {}", ledger.spent_count());
            return Ok(());
        }
        Err(StorageError::MissingUtxoState) => {}
        Err(error) => return Err(Box::new(error)),
    }

    let chain = storage::load_blockchain(&connection)?;
    verify_network(chain.network_id(), expected_network_id)?;

    let ledger = chain.replay_utxo_ledger(&initial_ledger).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "Blockchain UTXO replay failed; migration cancelled",
        )
    })?;

    storage::save_blockchain_with_utxo_ledger(&mut connection, &chain, &initial_ledger, &ledger)?;

    println!("Migration successful.");
    print_chain_status(&chain);
    println!("Persisted unspent outputs: {}", ledger.unspent_count());
    println!("Persisted spent outputs: {}", ledger.spent_count());

    Ok(())
}

fn verify_network(actual: NetworkId, expected: NetworkId) -> Result<(), Box<dyn Error>> {
    if actual != expected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Network ID mismatch. Database was not modified.",
        )
        .into());
    }

    Ok(())
}

fn print_chain_status(chain: &Blockchain) {
    println!("Chain valid: {}", chain.is_valid());
    println!("Blocks: {}", chain.block_count());
    println!("Latest height: {}", chain.latest_block().height());
    println!("Latest hash: {}", chain.latest_block().hash());
    println!("Difficulty: {}", chain.difficulty());
}

fn mempool_file_path(network_name: &str) -> PathBuf {
    PathBuf::from("data")
        .join(format!("{network_name}-v2"))
        .join("mempool.json")
}

fn load_confirmed_ledger(
    connection: &Connection,
    expected_network_id: NetworkId,
) -> Result<(Blockchain, UtxoLedger), Box<dyn Error>> {
    let initial_ledger = UtxoLedger::new_for_network(expected_network_id);
    match storage::load_blockchain_with_utxo_ledger(connection, &initial_ledger) {
        Ok((chain, ledger)) => {
            verify_network(chain.network_id(), expected_network_id)?;
            Ok((chain, ledger))
        }
        Err(StorageError::MissingUtxoState) => {
            let chain = storage::load_blockchain(connection)?;
            verify_network(chain.network_id(), expected_network_id)?;
            let ledger = chain.replay_utxo_ledger(&initial_ledger).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "Blockchain UTXO replay failed")
            })?;
            Ok((chain, ledger))
        }
        Err(error) => Err(Box::new(error)),
    }
}

fn load_or_create_mempool(
    network_name: &str,
    confirmed_ledger: &UtxoLedger,
) -> Result<UtxoMempool, Box<dyn Error>> {
    let pool_path = mempool_file_path(network_name);
    if pool_path.exists() {
        let mut pool = UtxoMempool::load_json(&pool_path, confirmed_ledger)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        pool.reconcile(confirmed_ledger);
        Ok(pool)
    } else {
        Ok(UtxoMempool::new(confirmed_ledger))
    }
}

fn send_transaction_cli(
    database_path: &PathBuf,
    network_name: &str,
    expected_network_id: NetworkId,
    to_address: &str,
    amount_units: u64,
    fee_units: u64,
    wallet_path: &Path,
) -> Result<(), Box<dyn Error>> {
    if amount_units == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "amount_units must be greater than zero",
        )
        .into());
    }
    if !wallet_path.exists() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("Wallet not found: {}", wallet_path.display()),
        )
        .into());
    }

    let passphrase = read_passphrase("Enter wallet passphrase: ")?;
    let wallet = Wallet::load_encrypted(wallet_path, &passphrase)?;
    let sender_address = wallet.address();

    let connection = Connection::open_with_flags(database_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let (_chain, confirmed_ledger) = load_confirmed_ledger(&connection, expected_network_id)?;
    let mut mempool = load_or_create_mempool(network_name, &confirmed_ledger)?;

    let required_total = amount_units.checked_add(fee_units).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "amount + fee overflowed u64")
    })?;

    let mut selected: Vec<(UtxoOutPoint, u64)> = Vec::new();
    let mut selected_total = 0u64;
    for outpoint in confirmed_ledger.unspent_outpoints() {
        let mut pending_spent = std::collections::HashSet::new();
        for pending_tx in mempool.transactions() {
            for input in &pending_tx.inputs {
                pending_spent.insert(input.previous_output.clone());
            }
        }

        if pending_spent.contains(outpoint) {
            continue;
        }
        if let Some(output) = confirmed_ledger.get_unspent(outpoint) {
            if output.recipient == sender_address {
                selected.push((outpoint.clone(), output.amount_units));
                selected_total = selected_total.saturating_add(output.amount_units);
                if selected_total >= required_total {
                    break;
                }
            }
        }
    }

    if selected_total < required_total {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "insufficient available balance: needed {required_total} units, found {selected_total} units"
            ),
        )
        .into());
    }

    let mut inputs = Vec::with_capacity(selected.len());
    let mut keys = Vec::with_capacity(selected.len());
    for (outpoint, _) in &selected {
        inputs.push(UtxoInput {
            previous_output: outpoint.clone(),
            public_key: [0u8; 32],
            signature: [0u8; 64],
        });
        keys.push(wallet.signing_key().clone());
    }

    let mut outputs = vec![UtxoOutput {
        recipient: to_address.to_string(),
        amount_units,
    }];
    let change_units = selected_total - required_total;
    if change_units > 0 {
        outputs.push(UtxoOutput {
            recipient: sender_address.clone(),
            amount_units: change_units,
        });
    }

    let mut tx = UtxoTransaction {
        network_id: expected_network_id,
        inputs,
        outputs,
    };
    if !tx.sign_all_inputs(&keys) {
        return Err(io::Error::other("failed to sign transaction inputs").into());
    }

    let tx_id = mempool
        .add_transaction(tx)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;

    let pool_path = mempool_file_path(network_name);
    mempool.save_json(&pool_path).map_err(io::Error::other)?;

    let tx_id_hex: String = tx_id.iter().map(|b| format!("{b:02x}")).collect();
    println!("Transaction queued in mempool: {tx_id_hex}");
    println!("From: {sender_address}");
    println!("To: {to_address}");
    println!(
        "Amount: {amount_units} units | Fee: {fee_units} units | Change: {change_units} units"
    );
    println!("Mempool file: {}", pool_path.display());
    Ok(())
}

fn mine_block(
    database_path: &PathBuf,
    network_name: &str,
    expected_network_id: NetworkId,
    reward_address: &str,
    data: &str,
) -> Result<(), Box<dyn Error>> {
    let mut connection = storage::open_database(database_path)?;
    let (mut chain, confirmed_ledger) = load_confirmed_ledger(&connection, expected_network_id)?;
    let mut mempool = load_or_create_mempool(network_name, &confirmed_ledger)?;

    let base_ledger = UtxoLedger::new_for_network(expected_network_id);
    let mined_block = chain
        .mine_block_with_utxo_mempool(data, reward_address, &mut mempool, &base_ledger)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    let block_height = mined_block.height();
    let block_hash = mined_block.hash().to_string();

    let pool_path = mempool_file_path(network_name);
    mempool.save_json(&pool_path).map_err(io::Error::other)?;

    storage::save_blockchain(&mut connection, &chain)?;
    println!(
        "Mined block #{} ({}) on {}",
        block_height, block_hash, network_name
    );
    Ok(())
}

fn resolve_wallet_path(network_name: &str, custom_path: Option<&str>) -> PathBuf {
    match custom_path {
        Some(p) => PathBuf::from(p),
        None => PathBuf::from("wallets")
            .join(format!("{network_name}-v2"))
            .join("default.wallet.json"),
    }
}

fn read_passphrase(prompt: &str) -> Result<String, Box<dyn Error>> {
    if let Ok(pass) = env::var("CHERAKS_WALLET_PASSPHRASE") {
        if !pass.is_empty() {
            return Ok(pass);
        }
    }
    print!("{prompt}");
    io::stdout().flush()?;
    let mut line = String::new();
    let stdin = io::stdin();
    stdin.lock().read_line(&mut line)?;
    let trimmed = line.trim_end_matches(&['\r', '\n'][..]).to_string();
    if trimmed.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "wallet passphrase cannot be empty",
        )
        .into());
    }
    Ok(trimmed)
}

fn create_wallet_cli(wallet_path: &Path) -> Result<(), Box<dyn Error>> {
    if wallet_path.exists() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "Wallet already exists: {}. Refusing to overwrite.",
                wallet_path.display()
            ),
        )
        .into());
    }
    let passphrase = read_passphrase("Enter new wallet passphrase: ")?;
    let wallet = Wallet::generate();
    wallet.save_encrypted(wallet_path, &passphrase)?;
    println!("Encrypted wallet created: {}", wallet_path.display());
    println!("Address: {}", wallet.address());
    Ok(())
}

fn show_wallet_address_cli(wallet_path: &Path) -> Result<(), Box<dyn Error>> {
    if !wallet_path.exists() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("Wallet not found: {}", wallet_path.display()),
        )
        .into());
    }
    let passphrase = read_passphrase("Enter wallet passphrase: ")?;
    let wallet = Wallet::load_encrypted(wallet_path, &passphrase)?;
    println!("Wallet file: {}", wallet_path.display());
    println!("Address: {}", wallet.address());
    Ok(())
}

fn compute_address_balance_units(ledger: &UtxoLedger, address: &str) -> u64 {
    let mut total = 0u64;
    for outpoint in ledger.unspent_outpoints() {
        if let Some(output) = ledger.get_unspent(outpoint) {
            if output.recipient == address {
                total = total.saturating_add(output.amount_units);
            }
        }
    }
    total
}

fn show_balance_cli(
    database_path: &PathBuf,
    expected_network_id: NetworkId,
    address: &str,
) -> Result<(), Box<dyn Error>> {
    let connection = Connection::open_with_flags(database_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let initial_ledger = UtxoLedger::new_for_network(expected_network_id);

    let ledger = match storage::load_blockchain_with_utxo_ledger(&connection, &initial_ledger) {
        Ok((chain, ledger)) => {
            verify_network(chain.network_id(), expected_network_id)?;
            ledger
        }
        Err(StorageError::MissingUtxoState) => {
            let chain = storage::load_blockchain(&connection)?;
            verify_network(chain.network_id(), expected_network_id)?;
            chain.replay_utxo_ledger(&initial_ledger).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "Blockchain UTXO replay failed")
            })?
        }
        Err(error) => return Err(Box::new(error)),
    };

    let units = compute_address_balance_units(&ledger, address);
    let whole_chk = units / ATOMIC_UNITS_PER_CHK;
    let frac_units = units % ATOMIC_UNITS_PER_CHK;
    println!("Address: {address}");
    println!("Balance: {whole_chk}.{:08} CHK ({units} units)", frac_units);
    Ok(())
}

fn print_usage() {
    eprintln!("Usage:");
    eprintln!("  cheraks --network mainnet init");
    eprintln!("  cheraks --network testnet init");
    eprintln!("  cheraks --network mainnet status");
    eprintln!("  cheraks --network testnet status");
    eprintln!("  cheraks --network mainnet migrate");
    eprintln!("  cheraks --network testnet migrate");
    eprintln!("  cheraks --network mainnet mine <reward_address> [data]");
    eprintln!("  cheraks --network testnet mine <reward_address> [data]");
    eprintln!("  cheraks --network <mainnet|testnet> wallet-create [wallet_path]");
    eprintln!("  cheraks --network <mainnet|testnet> wallet-address [wallet_path]");
    eprintln!("  cheraks --network <mainnet|testnet> balance <address>");
    eprintln!("  cheraks --network <mainnet|testnet> mempool");
    eprintln!("  cheraks --network <mainnet|testnet> tx <tx_id_hex>");
    eprintln!("  cheraks --network <mainnet|testnet> send <to_address> <amount_units> [fee_units] [wallet_path]");
}
