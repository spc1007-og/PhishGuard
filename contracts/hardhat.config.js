require("@nomicfoundation/hardhat-toolbox");

// For Sepolia later, put these in contracts/.env (never commit it):
//   SEPOLIA_RPC_URL=...   (from Alchemy or Infura)
//   PRIVATE_KEY=...       (a throwaway test wallet only)
const { SEPOLIA_RPC_URL, PRIVATE_KEY } = process.env;

module.exports = {
  solidity: "0.8.24",
  networks: {
    ...(SEPOLIA_RPC_URL && PRIVATE_KEY
      ? { sepolia: { url: SEPOLIA_RPC_URL, accounts: [PRIVATE_KEY] } }
      : {}),
  },
};
