#pragma once

#include "duckdb.hpp"

namespace duckdb {

//! Name fixed by DuckDB's static-extension codegen, which derives it from the extension name
//! ("rls" -> RlsExtension). Renaming it breaks generated_extension_loader.cpp.
class RlsExtension : public Extension {
public:
	void Load(DuckDB &db) override;
	std::string Name() override;
	std::string Version() const override;
};

} // namespace duckdb
