#pragma once

#include "duckdb/optimizer/optimizer_extension.hpp"
#include "duckdb/main/client_context.hpp"

namespace duckdb {

void InitializeRLSTables(ClientContext &context);
void OnLoadFunction(ClientContext &context);

class RLSOptimizerExtension : public OptimizerExtension {
public:
	RLSOptimizerExtension();
};

} // namespace duckdb
