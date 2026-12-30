const { expect } = require("chai");
const { ethers } = require("hardhat");

describe("ThreatRegistry", function () {
  let registry, owner, voter1, voter2, stranger;
  const urlHash = ethers.keccak256(ethers.toUtf8Bytes("http://bad.example"));
  const Phishing = 3;

  beforeEach(async () => {
    [owner, voter1, voter2, stranger] = await ethers.getSigners();
    const Registry = await ethers.getContractFactory("ThreatRegistry");
    registry = await Registry.deploy();
  });

  it("records a verdict from an analyzer", async () => {
    await registry.recordThreat(urlHash, Phishing, 910, "");
    expect(await registry.isKnown(urlHash)).to.equal(true);
    const rec = await registry.getRecord(urlHash);
    expect(rec.verdict).to.equal(Phishing);
    expect(rec.riskScore).to.equal(910);
  });

  it("blocks non-analyzers and duplicates", async () => {
    await expect(
      registry.connect(stranger).recordThreat(urlHash, Phishing, 900, "")
    ).to.be.revertedWith("Not an analyzer");
    await registry.recordThreat(urlHash, Phishing, 900, "");
    await expect(registry.recordThreat(urlHash, Phishing, 900, "")).to.be.revertedWith(
      "Already recorded"
    );
  });

  it("lets the owner add analyzers", async () => {
    await registry.setAnalyzer(stranger.address, true);
    await registry.connect(stranger).recordThreat(urlHash, Phishing, 800, "");
    expect(await registry.isKnown(urlHash)).to.equal(true);
  });

  it("tracks votes and reputation, one vote per wallet", async () => {
    await registry.recordThreat(urlHash, Phishing, 900, "");
    await registry.connect(voter1).vote(urlHash, true);
    await registry.connect(voter2).vote(urlHash, false);
    const rec = await registry.getRecord(urlHash);
    expect(rec.upvotes).to.equal(1);
    expect(rec.downvotes).to.equal(1);
    expect(await registry.reputation(owner.address)).to.equal(0);
    await expect(registry.connect(voter1).vote(urlHash, true)).to.be.revertedWith(
      "Already voted"
    );
  });

  it("rejects votes on unknown URLs", async () => {
    await expect(registry.connect(voter1).vote(urlHash, true)).to.be.revertedWith(
      "Unknown URL"
    );
  });
});
