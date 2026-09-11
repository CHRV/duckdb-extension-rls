#pragma once

#include "duckdb/optimizer/optimizer_extension.hpp"

namespace duckdb {

class RLSOptimizerExtension : public OptimizerExtension {
public:
	RLSOptimizerExtension();
};

} // namespace duckdb
